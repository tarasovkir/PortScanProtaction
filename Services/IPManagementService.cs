using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;
using PortScanProtection.Models;

namespace PortScanProtection.Services
{
    /// <summary>
    /// Сервис управления IP-адресами (белый и черный списки)
    /// </summary>
    public class IPManagementService : IDisposable
    {
        private readonly ILogger<IPManagementService> _logger;
        private readonly FirewallManager _firewallManager;
        private PortScanDetectionService _portScanDetectionService;
        private readonly string _whitelistFile = "whitelist.json";
        private readonly string _blacklistFile = "blacklist.json";

        private List<WhitelistedIP> _whitelist = new();
        private List<BlacklistedIP> _blacklist = new();
        private readonly object _blacklistLock = new object(); // Блокировка для предотвращения race condition
        private readonly SemaphoreSlim _fileSaveSemaphore = new SemaphoreSlim(1, 1); // Семафор для синхронизации записи файлов
        private int _nextBlacklistId = 1; // Счетчик для генерации уникальных ID

        public event EventHandler<IPListChangedEventArgs> WhitelistChanged;
        public event EventHandler<IPListChangedEventArgs> BlacklistChanged;

        public IPManagementService(ILogger<IPManagementService> logger, FirewallManager firewallManager)
        {
            _logger = logger;
            _firewallManager = firewallManager;
            // Инициализация будет выполнена асинхронно через InitializeAsync()
        }

        /// <summary>
        /// Устанавливает ссылку на PortScanDetectionService (вызывается после создания всех сервисов)
        /// </summary>
        public void SetPortScanDetectionService(PortScanDetectionService portScanDetectionService)
        {
            _portScanDetectionService = portScanDetectionService;
        }

        /// <summary>
        /// Асинхронная инициализация сервиса
        /// </summary>
        public async Task InitializeAsync()
        {
            await LoadLists();
        }

        /// <summary>
        /// Безопасная запись файла с повторными попытками
        /// </summary>
        private async Task SafeWriteFileAsync(string filePath, string content, int maxRetries = 3)
        {
            for (int attempt = 1; attempt <= maxRetries; attempt++)
            {
                try
                {
                    // Используем временный файл для атомарной записи
                    var tempFile = filePath + ".tmp";
                    await File.WriteAllTextAsync(tempFile, content);

                    // Атомарно заменяем оригинальный файл
                    if (File.Exists(filePath))
                    {
                        File.Delete(filePath);
                    }
                    File.Move(tempFile, filePath);

                    return; // Успешно записали
                }
                catch (IOException ex) when (attempt < maxRetries)
                {
                    _logger.LogWarning("Попытка {Attempt}/{MaxRetries} записи файла {FilePath} неудачна: {Error}",
                                     attempt, maxRetries, filePath, ex.Message);

                    // Ждем перед повторной попыткой
                    await Task.Delay(100 * attempt);
                }
                catch (IOException ex) when (attempt == maxRetries)
                {
                    _logger.LogError(ex, "Не удалось записать файл {FilePath} после {MaxRetries} попыток", filePath, maxRetries);
                    throw;
                }
            }
        }

        /// <summary>
        /// Загрузка списков из файлов
        /// </summary>
        private async Task LoadLists()
        {
            try
            {
                if (File.Exists(_whitelistFile))
                {
                    var whitelistJson = File.ReadAllText(_whitelistFile);
                    var whitelistData = JsonConvert.DeserializeObject<List<WhitelistedIPData>>(whitelistJson);
                    _whitelist = whitelistData?.Select(ConvertToWhitelistedIP).ToList() ?? new List<WhitelistedIP>();
                }

                if (File.Exists(_blacklistFile))
                {
                    var blacklistJson = File.ReadAllText(_blacklistFile);
                    var blacklistData = JsonConvert.DeserializeObject<List<BlacklistedIPData>>(blacklistJson);
                    _blacklist = blacklistData?.Select(ConvertToBlacklistedIP).ToList() ?? new List<BlacklistedIP>();
                }

                // Инициализируем счетчик ID на основе максимального существующего ID
                lock (_blacklistLock)
                {
                    _nextBlacklistId = _blacklist.Count > 0 ? _blacklist.Max(b => b.Id) + 1 : 1;
                }

                // Очищаем дубликаты после загрузки
                await CleanupDuplicatesAsync();

                _logger.LogInformation($"Загружено {_whitelist.Count(w => w.IsActive)} адресов в белом списке, {_blacklist.Count(b => b.IsActive)} в черном");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при загрузке списков IP");
            }
        }

        /// <summary>
        /// Сохранение списков в файлы с синхронизацией
        /// </summary>
        private async Task SaveLists()
        {
            await _fileSaveSemaphore.WaitAsync();
            try
            {
                // Создаем копии данных внутри семафора для консистентности
                List<object> whitelistData, blacklistData;
                lock (_blacklistLock)
                {
                    whitelistData = _whitelist.Select(ConvertFromWhitelistedIP).ToList<object>();
                    blacklistData = _blacklist.Select(ConvertFromBlacklistedIP).ToList<object>();
                }

                // Сериализуем и записываем файлы
                var whitelistJson = JsonConvert.SerializeObject(whitelistData, Formatting.Indented);
                var blacklistJson = JsonConvert.SerializeObject(blacklistData, Formatting.Indented);

                // Используем безопасную запись с повторными попытками
                await SafeWriteFileAsync(_whitelistFile, whitelistJson);
                await SafeWriteFileAsync(_blacklistFile, blacklistJson);

                _logger.LogDebug("Списки IP сохранены");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при сохранении списков IP");
            }
            finally
            {
                _fileSaveSemaphore.Release();
            }
        }

        /// <summary>
        /// Проверка, находится ли IP в белом списке
        /// </summary>
        public bool IsWhitelisted(IPAddress ipAddress)
        {
            return _whitelist.Any(w => w.IPAddress.Equals(ipAddress) && w.IsActive);
        }

        /// <summary>
        /// Проверка, находится ли IP в черном списке
        /// </summary>
        public bool IsBlacklisted(IPAddress ipAddress)
        {
            var blacklistedItem = _blacklist.FirstOrDefault(b => b.IPAddress.Equals(ipAddress) && b.IsActive);
            if (blacklistedItem != null)
            {
                // Проверяем, не истек ли срок блокировки
                if (blacklistedItem.ExpiryDate.HasValue && blacklistedItem.ExpiryDate < DateTime.Now)
                {
                    blacklistedItem.IsActive = false;
                    _ = SaveLists(); // Асинхронное сохранение
                    return false;
                }
                return true;
            }
            return false;
        }

        /// <summary>
        /// Добавление IP в белый список
        /// </summary>
        public async Task<bool> AddToWhitelistAsync(IPAddress ipAddress, string description = null, string addedBy = "System")
        {
            try
            {
                if (IsWhitelisted(ipAddress))
                {
                    _logger.LogWarning($"IP {ipAddress} уже в белом списке");
                    return false;
                }

                var whitelistedIP = new WhitelistedIP
                {
                    Id = _whitelist.Count > 0 ? _whitelist.Max(w => w.Id) + 1 : 1,
                    IPAddress = ipAddress,
                    Description = description ?? $"Добавлен {DateTime.Now:dd.MM.yyyy}",
                    AddedDate = DateTime.Now,
                    AddedBy = addedBy,
                    IsActive = true
                };

                _whitelist.Add(whitelistedIP);
                await SaveLists();

                WhitelistChanged?.Invoke(this, new IPListChangedEventArgs(ipAddress, IPListAction.Added));
                _logger.LogInformation($"IP {ipAddress} добавлен в белый список");
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"Ошибка при добавлении IP {ipAddress} в белый список");
                return false;
            }
        }

        /// <summary>
        /// Добавление IP в черный список
        /// </summary>
        public async Task<bool> AddToBlacklistAsync(IPAddress ipAddress, string reason, int blockDurationHours = 24)
        {
            try
            {
                lock (_blacklistLock)
                {
                    // Сначала деактивируем все существующие записи для данного IP
                    var existingItems = _blacklist.Where(b => b.IPAddress.Equals(ipAddress) && b.IsActive).ToList();

                    if (existingItems.Count > 0)
                    {
                        // Если есть активные записи, обновляем последнюю и деактивируем остальные
                        var latestItem = existingItems.OrderByDescending(b => b.BlockedDate).First();

                        // Деактивируем все кроме последней
                        foreach (var item in existingItems.Where(b => b.Id != latestItem.Id))
                        {
                            item.IsActive = false;
                        }

                        // Обновляем последнюю запись
                        latestItem.ScanAttempts++;
                        latestItem.BlockedDate = DateTime.Now;
                        latestItem.ExpiryDate = DateTime.Now.AddHours(blockDurationHours);
                        latestItem.Reason = reason;
                        _logger.LogInformation($"Обновлена запись для IP {ipAddress}, попыток сканирования: {latestItem.ScanAttempts}");
                    }
                    else
                    {
                        // Создаем новую запись с уникальным ID
                        var blacklistedIP = new BlacklistedIP
                        {
                            Id = _nextBlacklistId++,
                            IPAddress = ipAddress,
                            Reason = reason,
                            BlockedDate = DateTime.Now,
                            ExpiryDate = DateTime.Now.AddHours(blockDurationHours),
                            ScanAttempts = 1,
                            IsActive = true
                        };
                        _blacklist.Add(blacklistedIP);
                        _logger.LogInformation($"Создана новая запись для IP {ipAddress} с ID {blacklistedIP.Id}");
                    }
                }

                await SaveLists();
                BlacklistChanged?.Invoke(this, new IPListChangedEventArgs(ipAddress, IPListAction.Added));
                _logger.LogWarning($"IP {ipAddress} заблокирован: {reason}");
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"Ошибка при блокировке IP {ipAddress}");
                return false;
            }
        }

        /// <summary>
        /// Удаление IP из белого списка
        /// </summary>
        public async Task<bool> RemoveFromWhitelistAsync(IPAddress ipAddress)
        {
            try
            {
                var item = _whitelist.FirstOrDefault(w => w.IPAddress.Equals(ipAddress));
                if (item != null)
                {
                    _whitelist.Remove(item);
                    await SaveLists();
                    WhitelistChanged?.Invoke(this, new IPListChangedEventArgs(ipAddress, IPListAction.Removed));
                    _logger.LogInformation($"IP {ipAddress} удален из белого списка");
                    return true;
                }
                return false;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"Ошибка при удалении IP {ipAddress} из белого списка");
                return false;
            }
        }

        /// <summary>
        /// Разблокировка IP
        /// </summary>
        public async Task<bool> UnblockIPAsync(IPAddress ipAddress)
        {
            try
            {
                bool hasActiveItems = false;
                int activeItemsCount = 0;

                lock (_blacklistLock)
                {
                    // Ищем только активные записи для разблокировки
                    var activeItems = _blacklist.Where(b => b.IPAddress.Equals(ipAddress) && b.IsActive).ToList();

                    if (activeItems.Any())
                    {
                        hasActiveItems = true;
                        activeItemsCount = activeItems.Count;

                        // Деактивируем все активные записи для данного IP
                        foreach (var item in activeItems)
                        {
                            item.IsActive = false;
                            _logger.LogInformation($"IP {ipAddress} разблокирован (ID: {item.Id})");
                        }

                        BlacklistChanged?.Invoke(this, new IPListChangedEventArgs(ipAddress, IPListAction.Removed));
                        _logger.LogInformation($"IP {ipAddress} полностью разблокирован ({activeItemsCount} записей)");
                    }
                    else
                    {
                        _logger.LogWarning($"IP {ipAddress} не найден в активных записях черного списка");
                        return false;
                    }
                }

                if (hasActiveItems)
                {
                    // Разблокируем IP через Windows Firewall (вне блока lock)
                    var firewallUnblocked = await _firewallManager.UnblockIPAsync(ipAddress.ToString());
                    if (!firewallUnblocked)
                    {
                        _logger.LogWarning("Не удалось разблокировать IP {IPAddress} в Windows Firewall", ipAddress);
                    }

                    // Сбрасываем флаг сканера для возможности повторной блокировки
                    _portScanDetectionService?.ResetScannerFlag(ipAddress);
                }

                await SaveLists();
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"Ошибка при разблокировке IP {ipAddress}");
                return false;
            }
        }

        /// <summary>
        /// Получение белого списка
        /// </summary>
        public List<WhitelistedIP> GetWhitelist() => _whitelist.Where(w => w.IsActive).ToList();

        /// <summary>
        /// Получение черного списка
        /// </summary>
        public List<BlacklistedIP> GetBlacklist() => _blacklist.Where(b => b.IsActive).ToList();

        /// <summary>
        /// Очистка истекших блокировок
        /// </summary>
        public async Task CleanupExpiredBlocksAsync()
        {
            var expiredItems = _blacklist.Where(b => b.IsActive &&
                                                   b.ExpiryDate.HasValue &&
                                                   b.ExpiryDate < DateTime.Now).ToList();

            foreach (var item in expiredItems)
            {
                item.IsActive = false;
                _logger.LogInformation($"Истекла блокировка для IP {item.IPAddress}");

                // Разблокируем IP через Windows Firewall
                var firewallUnblocked = await _firewallManager.UnblockIPAsync(item.IPAddress.ToString());
                if (!firewallUnblocked)
                {
                    _logger.LogWarning("Не удалось разблокировать IP {IPAddress} в Windows Firewall (истек срок)", item.IPAddress);
                }

                // Сбрасываем флаг сканера для возможности повторной блокировки
                _portScanDetectionService?.ResetScannerFlag(item.IPAddress);
            }

            if (expiredItems.Any())
            {
                await SaveLists();
                _logger.LogInformation($"Очищено {expiredItems.Count} истекших блокировок");
            }
        }

        /// <summary>
        /// Очистка дубликатов и неактивных записей
        /// </summary>
        public async Task CleanupDuplicatesAsync()
        {
            var duplicatesRemoved = 0;
            var inactiveRemoved = 0;

            lock (_blacklistLock)
            {
                // Удаляем неактивные записи старше 30 дней
                var oldInactiveItems = _blacklist.Where(b => !b.IsActive &&
                                                            b.BlockedDate < DateTime.Now.AddDays(-30)).ToList();

                foreach (var item in oldInactiveItems)
                {
                    _blacklist.Remove(item);
                    inactiveRemoved++;
                }

                // Удаляем дубликаты (оставляем только последнюю активную запись для каждого IP)
                var ipGroups = _blacklist.GroupBy(b => b.IPAddress.ToString()).ToList();

                foreach (var group in ipGroups)
                {
                    var items = group.OrderByDescending(b => b.BlockedDate).ToList();
                    var activeItems = items.Where(b => b.IsActive).ToList();

                    // Если есть несколько активных записей для одного IP, оставляем только последнюю
                    if (activeItems.Count > 1)
                    {
                        _logger.LogWarning($"Найдено {activeItems.Count} активных записей для IP {group.Key}, оставляем только последнюю");

                        // Деактивируем все кроме первой (самой новой)
                        for (int i = 1; i < activeItems.Count; i++)
                        {
                            activeItems[i].IsActive = false;
                            duplicatesRemoved++;
                            _logger.LogDebug($"Деактивирована дублирующая запись ID {activeItems[i].Id} для IP {group.Key}");
                        }
                    }
                }

                // Обновляем счетчик ID после очистки
                _nextBlacklistId = _blacklist.Count > 0 ? _blacklist.Max(b => b.Id) + 1 : 1;
            }

            if (duplicatesRemoved > 0 || inactiveRemoved > 0)
            {
                _logger.LogInformation($"Очистка завершена: деактивировано {duplicatesRemoved} дубликатов, удалено {inactiveRemoved} старых записей");
                await SaveLists();
            }
        }

        // Вспомогательные классы для сериализации
        private class WhitelistedIPData
        {
            public int Id { get; set; }
            public string IPAddress { get; set; }
            public string Description { get; set; }
            public DateTime AddedDate { get; set; }
            public string AddedBy { get; set; }
            public bool IsActive { get; set; }
        }

        private class BlacklistedIPData
        {
            public int Id { get; set; }
            public string IPAddress { get; set; }
            public string Reason { get; set; }
            public DateTime BlockedDate { get; set; }
            public DateTime? ExpiryDate { get; set; }
            public int ScanAttempts { get; set; }
            public bool IsActive { get; set; }
        }

        private WhitelistedIP ConvertToWhitelistedIP(WhitelistedIPData data)
        {
            return new WhitelistedIP
            {
                Id = data.Id,
                IPAddress = IPAddress.Parse(data.IPAddress),
                Description = data.Description,
                AddedDate = data.AddedDate,
                AddedBy = data.AddedBy,
                IsActive = data.IsActive
            };
        }

        private BlacklistedIP ConvertToBlacklistedIP(BlacklistedIPData data)
        {
            return new BlacklistedIP
            {
                Id = data.Id,
                IPAddress = IPAddress.Parse(data.IPAddress),
                Reason = data.Reason,
                BlockedDate = data.BlockedDate,
                ExpiryDate = data.ExpiryDate,
                ScanAttempts = data.ScanAttempts,
                IsActive = data.IsActive
            };
        }

        private WhitelistedIPData ConvertFromWhitelistedIP(WhitelistedIP item)
        {
            return new WhitelistedIPData
            {
                Id = item.Id,
                IPAddress = item.IPAddress.ToString(),
                Description = item.Description,
                AddedDate = item.AddedDate,
                AddedBy = item.AddedBy,
                IsActive = item.IsActive
            };
        }

        private BlacklistedIPData ConvertFromBlacklistedIP(BlacklistedIP item)
        {
            return new BlacklistedIPData
            {
                Id = item.Id,
                IPAddress = item.IPAddress.ToString(),
                Reason = item.Reason,
                BlockedDate = item.BlockedDate,
                ExpiryDate = item.ExpiryDate,
                ScanAttempts = item.ScanAttempts,
                IsActive = item.IsActive
            };
        }

        /// <summary>
        /// Освобождение ресурсов
        /// </summary>
        public void Dispose()
        {
            _fileSaveSemaphore?.Dispose();
        }
    }

    /// <summary>
    /// Аргументы события изменения IP списка
    /// </summary>
    public class IPListChangedEventArgs : EventArgs
    {
        public IPAddress IPAddress { get; }
        public IPListAction Action { get; }

        public IPListChangedEventArgs(IPAddress ipAddress, IPListAction action)
        {
            IPAddress = ipAddress;
            Action = action;
        }
    }

    /// <summary>
    /// Действие со списком IP
    /// </summary>
    public enum IPListAction
    {
        Added,
        Removed,
        Modified
    }
}
