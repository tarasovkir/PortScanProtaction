using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using PortScanProtection.Models;

namespace PortScanProtection.Services
{
    /// <summary>
    /// Сервис обнаружения сканирования портов
    /// </summary>
    public class PortScanDetectionService
    {
        private readonly ILogger<PortScanDetectionService> _logger;
        private readonly IPManagementService _ipManagementService;
        private readonly FirewallManager _firewallManager;
        private readonly SystemConfiguration _config;

        // Словарь для отслеживания активности по IP
        private readonly ConcurrentDictionary<IPAddress, IPActivity> _ipActivities = new();
        
        // Список последних событий
        private readonly ConcurrentQueue<NetworkEvent> _recentEvents = new();
        private const int MaxRecentEvents = 50000;



        public event EventHandler<PortScanDetectedEventArgs> PortScanDetected;
        public event EventHandler<NetworkEvent> NetworkEventDetected;

        public PortScanDetectionService(
            ILogger<PortScanDetectionService> logger,
            IPManagementService ipManagementService,
            FirewallManager firewallManager,
            SystemConfiguration config)
        {
            _logger = logger;
            _ipManagementService = ipManagementService;
            _firewallManager = firewallManager;
            _config = config;

            // Запускаем фоновую задачу очистки старых данных
            _ = Task.Run(CleanupOldActivitiesAsync);
        }

        /// <summary>
        /// Анализ сетевого пакета
        /// </summary>
        public async Task<NetworkEvent> AnalyzePacketAsync(IPAddress sourceIP, IPAddress destIP, int destPort, string protocol)
        {
            var networkEvent = new NetworkEvent
            {
                Timestamp = DateTime.Now,
                SourceIP = sourceIP,
                DestinationIP = destIP,
                DestinationPort = destPort,
                Protocol = protocol,
                EventType = NetworkEventType.Normal,
                Description = $"Подключение к порту {destPort}",
                IsBlocked = false
            };

            try
            {
                // Проверяем черный список
                if (_ipManagementService.IsBlacklisted(sourceIP))
                {
                    networkEvent.EventType = NetworkEventType.Blocked;
                    networkEvent.Description = "Заблокирован (черный список)";
                    networkEvent.IsBlocked = true;
                    _logger.LogWarning($"Заблокирован пакет от {sourceIP} (черный список)");
                    return networkEvent;
                }

                // Проверяем белый список
                if (_ipManagementService.IsWhitelisted(sourceIP))
                {
                    networkEvent.EventType = NetworkEventType.Allowed;
                    networkEvent.Description = "Разрешен (белый список)";
                    AddRecentEvent(networkEvent);
                    return networkEvent;
                }

                // Анализируем на предмет сканирования портов
                var scanResult = await AnalyzeForPortScanAsync(sourceIP, destPort);
                if (scanResult.IsPortScan)
                {
                    networkEvent.EventType = NetworkEventType.PortScan;
                    networkEvent.Description = $"Обнаружено сканирование портов ({scanResult.PortCount} портов за {scanResult.TimeWindow}с)";

                    // Блокируем IP только при первом обнаружении сканирования
                    if (_config.AutoBlockEnabled && scanResult.IsNewScanner)
                    {
                        _logger.LogInformation("Новый сканер обнаружен - блокируем IP {SourceIP}", sourceIP);

                        await _ipManagementService.AddToBlacklistAsync(
                            sourceIP,
                            $"Автоблокировка: сканирование {scanResult.PortCount} портов",
                            _config.BlockDurationHours);

                        // Блокируем IP через Windows Firewall
                        try
                        {
                            var firewallBlocked = await _firewallManager.BlockIPAsync(sourceIP.ToString());
                            if (firewallBlocked)
                            {
                                _logger.LogInformation("IP {SourceIP} успешно заблокирован в Windows Firewall", sourceIP);
                                networkEvent.Description += " - IP заблокирован в Firewall";
                            }
                            else
                            {
                                _logger.LogWarning("Не удалось заблокировать IP {SourceIP} через Windows Firewall (возможно нет прав администратора)", sourceIP);
                                networkEvent.Description += " - IP добавлен в черный список (Firewall недоступен)";
                            }
                        }
                        catch (Exception ex)
                        {
                            _logger.LogError(ex, "Исключение при блокировке IP {SourceIP} через Windows Firewall", sourceIP);
                            networkEvent.Description += " - IP добавлен в черный список (ошибка Firewall)";
                        }

                        networkEvent.IsBlocked = true;
                    }
                    else if (scanResult.IsPortScan && !scanResult.IsNewScanner)
                    {
                        _logger.LogDebug("ℹIP {SourceIP} уже определен как сканер - пропускаем блокировку", sourceIP);
                        networkEvent.Description += " - известный сканер";
                        networkEvent.IsBlocked = true; // Считаем уже заблокированным
                    }

                    // Уведомляем о обнаружении сканирования только для новых сканеров
                    if (scanResult.IsNewScanner)
                    {
                        PortScanDetected?.Invoke(this, new PortScanDetectedEventArgs(sourceIP, scanResult));
                        _logger.LogWarning("Обнаружен новый сканер портов: {SourceIP}", sourceIP);
                    }
                }
                else if (scanResult.IsSuspicious)
                {
                    networkEvent.EventType = NetworkEventType.SuspiciousActivity;
                    networkEvent.Description = $"Подозрительная активность ({scanResult.PortCount} портов)";
                    _logger.LogDebug("Подозрительная активность от {SourceIP} ({PortCount} портов)", sourceIP, scanResult.PortCount);
                }

                AddRecentEvent(networkEvent);
                NetworkEventDetected?.Invoke(this, networkEvent);
                return networkEvent;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при анализе пакета от {SourceIP}", sourceIP);
                return networkEvent;
            }
        }

        /// <summary>
        /// Анализ на предмет сканирования портов
        /// </summary>
        private Task<PortScanAnalysisResult> AnalyzeForPortScanAsync(IPAddress sourceIP, int port)
        {
            var activity = _ipActivities.GetOrAdd(sourceIP, _ => new IPActivity());

            lock (activity)
            {
                var now = DateTime.Now;
                var timeWindow = TimeSpan.FromSeconds(_config.TimeWindowSeconds);

                // Добавляем текущий порт
                activity.AccessedPorts.Add(new PortAccess { Port = port, Timestamp = now });

                // Удаляем старые записи
                activity.AccessedPorts.RemoveAll(pa => now - pa.Timestamp > timeWindow);

                // Подсчитываем уникальные порты в временном окне
                var uniquePorts = activity.AccessedPorts.Select(pa => pa.Port).Distinct().Count();
                var totalAccesses = activity.AccessedPorts.Count;

                // Определяем, является ли это сканированием
                bool isPortScan = uniquePorts >= _config.ScanThreshold;

                // Если достигнут порог сканирования и IP еще не помечен как сканер
                bool isNewScanner = isPortScan && !activity.IsScanner;

                // Помечаем IP как сканер при первом обнаружении
                if (isNewScanner)
                {
                    activity.IsScanner = true;
                    _logger.LogInformation("IP {SourceIP} впервые определен как сканер ({UniquePortsCount} уникальных портов)",
                                         sourceIP, uniquePorts);
                }

                var result = new PortScanAnalysisResult
                {
                    PortCount = uniquePorts,
                    TotalAccesses = totalAccesses,
                    TimeWindow = (int)timeWindow.TotalSeconds,
                    IsPortScan = isPortScan,
                    IsSuspicious = uniquePorts >= _config.ScanThreshold / 2,
                    IsNewScanner = isNewScanner // Новое поле для определения первого обнаружения
                };

                return Task.FromResult(result);
            }
        }

        /// <summary>
        /// Добавление события в список последних
        /// </summary>
        private void AddRecentEvent(NetworkEvent networkEvent)
        {
            _recentEvents.Enqueue(networkEvent);
            
            // Ограничиваем размер очереди
            while (_recentEvents.Count > MaxRecentEvents)
            {
                _recentEvents.TryDequeue(out _);
            }
        }

        /// <summary>
        /// Получение последних событий
        /// </summary>
        public List<NetworkEvent> GetRecentEvents(int count = 100)
        {
            return _recentEvents.TakeLast(count).Reverse().ToList();
        }

        /// <summary>
        /// Сбрасывает флаг сканера для IP адреса (используется при разблокировке)
        /// </summary>
        /// <param name="ipAddress">IP адрес для сброса флага</param>
        public void ResetScannerFlag(IPAddress ipAddress)
        {
            if (_ipActivities.TryGetValue(ipAddress, out var activity))
            {
                lock (activity)
                {
                    if (activity.IsScanner)
                    {
                        activity.IsScanner = false;
                        _logger.LogInformation("Сброшен флаг сканера для IP {IPAddress} - разрешена повторная блокировка", ipAddress);
                    }
                }
            }
        }



        /// <summary>
        /// Получение статистики
        /// </summary>
        public SystemStatistics GetStatistics()
        {
            var events = _recentEvents.ToList();
            return new SystemStatistics
            {
                TotalPacketsProcessed = events.Count,
                SuspiciousEvents = events.Count(e => e.EventType == NetworkEventType.PortScan || 
                                                   e.EventType == NetworkEventType.SuspiciousActivity),
                WhitelistedIPs = _ipManagementService.GetWhitelist().Count,
                BlacklistedIPs = _ipManagementService.GetBlacklist().Count,
                BlockedAttempts = events.Count(e => e.IsBlocked),
                LastUpdate = DateTime.Now
            };
        }

        /// <summary>
        /// Очистка старых данных активности
        /// </summary>
        private async Task CleanupOldActivitiesAsync()
        {
            while (true)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromMinutes(5)); // Очистка каждые 5 минут
                    
                    var cutoffTime = DateTime.Now.AddHours(-1); // Удаляем данные старше часа
                    var keysToRemove = new List<IPAddress>();
                    
                    foreach (var kvp in _ipActivities)
                    {
                        lock (kvp.Value)
                        {
                            kvp.Value.AccessedPorts.RemoveAll(pa => pa.Timestamp < cutoffTime);
                            
                            if (!kvp.Value.AccessedPorts.Any())
                            {
                                keysToRemove.Add(kvp.Key);
                            }
                        }
                    }
                    
                    foreach (var key in keysToRemove)
                    {
                        _ipActivities.TryRemove(key, out _);
                    }
                    
                    _logger.LogDebug("Очищено {InactiveRecordsCount} неактивных IP записей", keysToRemove.Count);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Ошибка при очистке старых данных активности");
                }
            }
        }
    }

    /// <summary>
    /// Активность IP-адреса
    /// </summary>
    public class IPActivity
    {
        public List<PortAccess> AccessedPorts { get; set; } = new();

        /// <summary>
        /// Флаг, указывающий что данный IP уже определен как сканер и заблокирован
        /// </summary>
        public bool IsScanner { get; set; } = false;
    }

    /// <summary>
    /// Доступ к порту
    /// </summary>
    public class PortAccess
    {
        public int Port { get; set; }
        public DateTime Timestamp { get; set; }
    }

    /// <summary>
    /// Результат анализа на сканирование портов
    /// </summary>
    public class PortScanAnalysisResult
    {
        public int PortCount { get; set; }
        public int TotalAccesses { get; set; }
        public int TimeWindow { get; set; }
        public bool IsPortScan { get; set; }
        public bool IsSuspicious { get; set; }

        /// <summary>
        /// Указывает, что это первое обнаружение сканирования от данного IP
        /// </summary>
        public bool IsNewScanner { get; set; }
    }

    /// <summary>
    /// Аргументы события обнаружения сканирования портов
    /// </summary>
    public class PortScanDetectedEventArgs : EventArgs
    {
        public IPAddress SourceIP { get; }
        public PortScanAnalysisResult AnalysisResult { get; }
        public DateTime DetectedAt { get; }

        public PortScanDetectedEventArgs(IPAddress sourceIP, PortScanAnalysisResult analysisResult)
        {
            SourceIP = sourceIP;
            AnalysisResult = analysisResult;
            DetectedAt = DateTime.Now;
        }
    }
}
