using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;
using PortScanProtection.Models;

namespace PortScanProtection.Services
{
    /// <summary>
    /// Сервис мониторинга сетевого трафика
    /// Реальный перехват и анализ сетевых пакетов
    /// </summary>
    public class NetworkMonitoringService
    {
        private readonly ILogger<NetworkMonitoringService> _logger;
        private readonly PortScanDetectionService _portScanDetectionService;
        private readonly ConnectionTrackingService _connectionTrackingService;
        private readonly IPManagementService _ipManagementService;
        private readonly SystemConfiguration _config;

        private CancellationTokenSource _cancellationTokenSource;
        private bool _isMonitoring = false;

        // Поля для перехвата пакетов
        private List<ICaptureDevice> _captureDevices = new();
        private readonly ConcurrentDictionary<IPAddress, PacketStatistics> _packetStats = new();
        private readonly object _statsLock = new object();

        public event EventHandler<NetworkEvent> PacketCaptured;
        public event EventHandler<string> MonitoringStatusChanged;

        public bool IsMonitoring => _isMonitoring;

        public NetworkMonitoringService(
            ILogger<NetworkMonitoringService> logger,
            PortScanDetectionService portScanDetectionService,
            ConnectionTrackingService connectionTrackingService,
            IPManagementService ipManagementService,
            SystemConfiguration config)
        {
            _logger = logger;
            _portScanDetectionService = portScanDetectionService;
            _connectionTrackingService = connectionTrackingService;
            _ipManagementService = ipManagementService;
            _config = config;
        }

        /// <summary>
        /// Запуск мониторинга
        /// </summary>
        public async Task StartMonitoringAsync()
        {
            if (_isMonitoring)
            {
                _logger.LogWarning("Мониторинг уже запущен");
                return;
            }

            // Проверяем что выбран хотя бы один интерфейс
            if (_config.SelectedNetworkInterfaces.Count == 0)
            {
                _logger.LogWarning("Невозможно запустить мониторинг: не выбрано ни одного интерфейса");
                MonitoringStatusChanged?.Invoke(this, "Ошибка: не выбрано ни одного интерфейса для мониторинга");
                return;
            }

            try
            {
                _cancellationTokenSource = new CancellationTokenSource();
                _isMonitoring = true;

                MonitoringStatusChanged?.Invoke(this, "Мониторинг запущен");
                _logger.LogInformation("Запуск мониторинга сетевого трафика");

                // Захват пакетов через SharpPcap
                await StartRealPacketCaptureAsync(_cancellationTokenSource.Token);
            }
            catch (OperationCanceledException)
            {
                _logger.LogInformation("Мониторинг остановлен");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при мониторинге сети");
                MonitoringStatusChanged?.Invoke(this, $"Ошибка: {ex.Message}");
            }
            finally
            {
                _isMonitoring = false;
                MonitoringStatusChanged?.Invoke(this, "Мониторинг остановлен");
            }
        }

        /// <summary>
        /// Остановка мониторинга
        /// </summary>
        public async Task StopMonitoringAsync()
        {
            if (!_isMonitoring)
            {
                _logger.LogWarning("Мониторинг не запущен");
                return;
            }

            _logger.LogInformation("Остановка мониторинга");
            _cancellationTokenSource?.Cancel();
            
            // Ждем завершения
            await Task.Delay(1000);
        }

        /// <summary>
        /// Реальный захват и анализ сетевых пакетов
        /// </summary>
        private async Task StartRealPacketCaptureAsync(CancellationToken cancellationToken)
        {
            _logger.LogInformation("Запуск реального захвата пакетов");

            try
            {
                // Получаем список доступных устройств
                var devices = CaptureDeviceList.Instance;
                if (devices.Count == 0)
                {
                    throw new InvalidOperationException("Не найдено сетевых устройств для перехвата. Убедитесь, что установлен Npcap.");
                }

                // Выбираем ВСЕ подходящие устройства для захвата
                _captureDevices = SelectAllCaptureDevices(devices);
                if (_captureDevices.Count == 0)
                {
                    if (_config.SelectedNetworkInterfaces.Count == 0)
                    {
                        _logger.LogWarning("Мониторинг остановлен: не выбрано ни одного интерфейса");
                        MonitoringStatusChanged?.Invoke(this, "Мониторинг остановлен: не выбрано ни одного интерфейса");
                        return; // Выходим без ошибки
                    }
                    throw new InvalidOperationException("Не удалось найти подходящие устройства для перехвата");
                }

                _logger.LogInformation($"Выбрано {_captureDevices.Count} устройств для мониторинга");

                // Настраиваем и запускаем все устройства
                foreach (var device in _captureDevices)
                {
                    try
                    {
                        _logger.LogInformation($"Настройка устройства: {device.Description}");

                        device.OnPacketArrival += OnPacketArrival;
                        device.Open(DeviceModes.Promiscuous, 1000);
                        device.Filter = "tcp or udp";
                        device.StartCapture();

                        _logger.LogInformation($"Мониторинг запущен: {device.Description}");
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, $"Не удалось запустить мониторинг: {device.Description}");
                    }
                }

                var activeDevices = _captureDevices.Count(d => d.Started);
                _logger.LogInformation($"Активно мониторится {activeDevices} из {_captureDevices.Count} устройств");

                // Запускаем задачу очистки статистики
                _ = Task.Run(() => CleanupPacketStatisticsAsync(cancellationToken));

                // Ждем отмены
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            catch (OperationCanceledException)
            {
                _logger.LogInformation("Захват пакетов остановлен");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при захвате пакетов");
                MonitoringStatusChanged?.Invoke(this, $"Ошибка захвата: {ex.Message}");
                throw;
            }
            finally
            {
                // Останавливаем захват на всех устройствах
                foreach (var device in _captureDevices)
                {
                    try
                    {
                        if (device.Started)
                        {
                            device.StopCapture();
                        }
                        device.Close();
                        device.OnPacketArrival -= OnPacketArrival;
                        device.Dispose();
                        _logger.LogInformation($"Остановлен мониторинг: {device.Description}");
                    }
                    catch (Exception ex)
                    {
                        _logger.LogError(ex, $"Ошибка при остановке захвата: {device.Description}");
                    }
                }
                _captureDevices.Clear();
            }
        }

        /// <summary>
        /// Выбор ВСЕХ подходящих устройств для захвата пакетов
        /// </summary>
        private List<ICaptureDevice> SelectAllCaptureDevices(CaptureDeviceList devices)
        {
            var selectedDevices = new List<ICaptureDevice>();

            _logger.LogInformation($"Анализ доступных устройств для захвата: {devices.Count}");
            for (int i = 0; i < devices.Count; i++)
            {
                _logger.LogInformation($"Устройство {i}: {devices[i].Description}");
            }

            // Используем выборочный мониторинг интерфейсов
            _logger.LogInformation("Используется выборочный мониторинг интерфейсов");

            if (_config.SelectedNetworkInterfaces.Count == 0)
            {
                _logger.LogWarning("Не выбрано ни одного интерфейса для мониторинга");
                return selectedDevices; // Возвращаем пустой список
            }

            foreach (var selectedInterface in _config.SelectedNetworkInterfaces)
            {
                var device = devices.FirstOrDefault(d =>
                    d.Description.Contains(selectedInterface, StringComparison.OrdinalIgnoreCase));

                if (device != null)
                {
                    selectedDevices.Add(device);
                    _logger.LogInformation($"Выбран интерфейс: {device.Description}");
                }
                else
                {
                    _logger.LogWarning($"Не найден интерфейс: {selectedInterface}");
                }
            }

            _logger.LogInformation($"Итого выбрано {selectedDevices.Count} интерфейсов из настроек");
            return selectedDevices;
        }

        /// <summary>
        /// Обработчик прибытия пакета
        /// </summary>
        private void OnPacketArrival(object sender, PacketCapture e)
        {
            try
            {
                var rawPacket = e.GetPacket();
                var packet = Packet.ParsePacket(rawPacket.LinkLayerType, rawPacket.Data);
                var device = sender as ICaptureDevice;

                // Убрано избыточное логирование каждого пакета

                // Запускаем анализ в отдельной задаче для производительности
                _ = Task.Run(async () => await AnalyzePacketAsync(packet, device));
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при обработке пакета");
            }
        }

        /// <summary>
        /// Анализ перехваченного пакета
        /// </summary>
        private async Task AnalyzePacketAsync(Packet packet, ICaptureDevice device = null)
        {
            try
            {
                var ipPacket = packet.Extract<IPPacket>();
                if (ipPacket == null)
                {
                    return; // Пакет не содержит IP данных
                }

                var sourceIP = ipPacket.SourceAddress;
                var destIP = ipPacket.DestinationAddress;

                // Анализируем только входящие пакеты (где мы - получатель)
                if (!IsLocalAddress(destIP))
                {
                    return; // Пропускаем пакет - не локальный адрес назначения
                }

                // Обновляем статистику пакетов
                UpdatePacketStatistics(sourceIP, ipPacket);

                // Анализируем TCP пакеты
                var tcpPacket = packet.Extract<TcpPacket>();
                if (tcpPacket != null)
                {
                    await AnalyzeTcpPacketAsync(sourceIP, destIP, tcpPacket, device);
                    return;
                }

                // Анализируем UDP пакеты
                var udpPacket = packet.Extract<UdpPacket>();
                if (udpPacket != null)
                {
                    await AnalyzeUdpPacketAsync(sourceIP, destIP, udpPacket, device);
                    return;
                }

                // Пакет не является TCP или UDP - игнорируем
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при анализе пакета");
            }
        }

        /// <summary>
        /// Анализ TCP пакета
        /// </summary>
        private async Task AnalyzeTcpPacketAsync(IPAddress sourceIP, IPAddress destIP, TcpPacket tcpPacket, ICaptureDevice device = null)
        {
            var destPort = tcpPacket.DestinationPort;
            var sourcePort = tcpPacket.SourcePort;
            var flags = (byte)tcpPacket.Flags;

            // Определяем тип сканирования по флагам
            var scanType = DetectTcpScanType(flags);
            var protocol = $"TCP-{scanType}";

            // Анализируем состояние соединения
            var connectionAnalysis = _connectionTrackingService.AnalyzePacket(
                sourceIP, destIP, sourcePort, destPort, protocol, flags);

            // Убрано избыточное логирование каждого TCP пакета

            // Обрабатываем только если нужно отображать
            if (connectionAnalysis.ShouldDisplay)
            {
                await ProcessPacketAsync(sourceIP, destIP, sourcePort, destPort, protocol, connectionAnalysis, flags, device);
            }
        }

        /// <summary>
        /// Анализ UDP пакета
        /// </summary>
        private async Task AnalyzeUdpPacketAsync(IPAddress sourceIP, IPAddress destIP, UdpPacket udpPacket, ICaptureDevice device = null)
        {
            var destPort = udpPacket.DestinationPort;
            var sourcePort = udpPacket.SourcePort;
            var protocol = "UDP";

            // Анализируем состояние соединения
            var connectionAnalysis = _connectionTrackingService.AnalyzePacket(
                sourceIP, destIP, sourcePort, destPort, protocol);

            // Убрано избыточное логирование каждого UDP пакета

            // Обрабатываем только если нужно отображать
            if (connectionAnalysis.ShouldDisplay)
            {
                await ProcessPacketAsync(sourceIP, destIP, sourcePort, destPort, protocol, connectionAnalysis, 0, device); // UDP не имеет флагов
            }
        }

        /// <summary>
        /// Обработка пакета с информацией о соединении
        /// </summary>
        private async Task ProcessPacketAsync(IPAddress sourceIP, IPAddress destIP, int sourcePort, int destPort,
            string protocol, ConnectionAnalysisResult connectionAnalysis, byte tcpFlags = 0, ICaptureDevice device = null)
        {
            try
            {
                // Анализируем пакет через сервис обнаружения
                var networkEvent = await _portScanDetectionService.AnalyzePacketAsync(sourceIP, destIP, destPort, protocol);

                // Добавляем информацию о соединении и новые поля
                networkEvent.IsNewConnection = connectionAnalysis.IsNewConnection;
                networkEvent.PacketCount = connectionAnalysis.PacketCount;
                networkEvent.SourcePort = sourcePort;
                networkEvent.NetworkInterface = GetInterfaceName(device);
                networkEvent.TcpFlags = FormatTcpFlags(tcpFlags);

                // Определяем статус соединения для нового формата
                bool isBlacklisted = _ipManagementService.IsBlacklisted(sourceIP);
                networkEvent.ConnectionStatus = GetConnectionStatus(connectionAnalysis, isBlacklisted);

                // Используем краткое описание события
                networkEvent.Description = networkEvent.EventDescription;

                // Уведомляем подписчиков
                PacketCaptured?.Invoke(this, networkEvent);

                // Логируем только критические события (port scan уже логируется в PortScanDetectionService)
                if (networkEvent.EventType == NetworkEventType.Blocked)
                {
                    _logger.LogInformation("Заблокирован пакет: {SourceIP} -> {DestIP}:{DestPort}", sourceIP, destIP, destPort);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при обработке пакета {SourceIP} -> {DestIP}:{DestPort}", sourceIP, destIP, destPort);
            }
        }

        /// <summary>
        /// Получение описания порта с указанием типа сервиса
        /// </summary>
        private string GetPortDescription(int port)
        {
            var serviceDescription = port switch
            {
                53 => "DNS-запрос",
                80 => "HTTP-подключение",
                443 => "HTTPS-подключение",
                21 => "FTP-подключение",
                22 => "SSH-подключение",
                23 => "Telnet-подключение",
                25 => "SMTP-подключение",
                110 => "POP3-подключение",
                143 => "IMAP-подключение",
                993 => "IMAPS-подключение",
                995 => "POP3S-подключение",
                123 => "NTP-синхронизация",
                137 => "NetBIOS-запрос",
                445 => "SMB-подключение",
                3389 => "RDP-подключение",
                5355 => "LLMNR-запрос",
                1900 => "UPnP-обнаружение",
                5353 => "mDNS-запрос",
                _ => $"Подключение к порту {port}"
            };

            return serviceDescription;
        }

        /// <summary>
        /// Форматирование TCP флагов в читаемый вид
        /// </summary>
        private string FormatTcpFlags(byte flags)
        {
            if (flags == 0)
                return "NULL";

            var flagList = new List<string>();

            if ((flags & 0x01) != 0) flagList.Add("FIN");
            if ((flags & 0x02) != 0) flagList.Add("SYN");
            if ((flags & 0x04) != 0) flagList.Add("RST");
            if ((flags & 0x08) != 0) flagList.Add("PSH");
            if ((flags & 0x10) != 0) flagList.Add("ACK");
            if ((flags & 0x20) != 0) flagList.Add("URG");
            if ((flags & 0x40) != 0) flagList.Add("ECE");
            if ((flags & 0x80) != 0) flagList.Add("CWR");

            return flagList.Count > 0 ? string.Join(",", flagList) : "NONE";
        }

        /// <summary>
        /// Определение статуса соединения
        /// </summary>
        private string GetConnectionStatus(ConnectionAnalysisResult connectionAnalysis, bool isBlacklisted)
        {
            if (isBlacklisted)
                return "Black list";

            return connectionAnalysis.ConnectionState switch
            {
                ConnectionState.New => "New",
                ConnectionState.Established => "New", // Для отображения считаем установленные как новые
                ConnectionState.Closing => "Closed",
                ConnectionState.Closed => "Closed",
                _ => "New"
            };
        }

        /// <summary>
        /// Получение названия сетевого интерфейса по устройству
        /// </summary>
        private string GetInterfaceName(ICaptureDevice device)
        {
            if (device?.Description == null)
                return "Unknown";

            // Извлекаем короткое имя интерфейса
            var description = device.Description;

            if (description.Contains("Loopback"))
                return "Loopback";
            if (description.Contains("Ethernet") || description.Contains("Realtek"))
                return "Ethernet";
            if (description.Contains("Wi-Fi") || description.Contains("Wireless"))
                return "Wi-Fi";
            if (description.Contains("VPN") || description.Contains("Radmin") || description.Contains("Windscribe"))
                return "VPN";
            if (description.Contains("VMware") || description.Contains("VirtualBox"))
                return "Virtual";

            // Если не удалось определить, возвращаем первые 20 символов
            return description.Length > 20 ? description.Substring(0, 20) + "..." : description;
        }

        /// <summary>
        /// Определение типа TCP сканирования по флагам
        /// </summary>
        private string DetectTcpScanType(byte flags)
        {
            // Битовые маски для TCP флагов
            const byte SYN = 0x02;
            const byte ACK = 0x10;
            const byte FIN = 0x01;
            const byte PSH = 0x08;
            const byte URG = 0x20;
            const byte RST = 0x04;

            // SYN сканирование (только SYN флаг)
            if ((flags & SYN) != 0 && (flags & ACK) == 0)
                return "SYN-Scan";

            // Connect сканирование (SYN + ACK)
            if ((flags & SYN) != 0 && (flags & ACK) != 0)
                return "Connect-Scan";

            // FIN сканирование
            if ((flags & FIN) != 0 && (flags & SYN) == 0 && (flags & ACK) == 0)
                return "FIN-Scan";

            // NULL сканирование (нет флагов)
            if (flags == 0)
                return "NULL-Scan";

            // Xmas сканирование (FIN + PSH + URG)
            if ((flags & FIN) != 0 && (flags & PSH) != 0 && (flags & URG) != 0)
                return "Xmas-Scan";

            // ACK сканирование
            if ((flags & ACK) != 0 && (flags & SYN) == 0)
                return "ACK-Scan";

            // RST пакет (сброс соединения)
            if ((flags & RST) != 0)
                return "RST-Response";

            return "Normal";
        }

        /// <summary>
        /// Проверка, является ли адрес локальным
        /// </summary>
        private bool IsLocalAddress(IPAddress address)
        {
            var bytes = address.GetAddressBytes();

            // 127.x.x.x (localhost)
            if (bytes[0] == 127) return true;

            // 192.168.x.x (частная сеть)
            if (bytes[0] == 192 && bytes[1] == 168) return true;

            // 10.x.x.x (частная сеть)
            if (bytes[0] == 10) return true;

            // 172.16.x.x - 172.31.x.x (частная сеть)
            if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return true;

            return false;
        }

        /// <summary>
        /// Обновление статистики пакетов
        /// </summary>
        private void UpdatePacketStatistics(IPAddress sourceIP, IPPacket ipPacket)
        {
            lock (_statsLock)
            {
                var stats = _packetStats.GetOrAdd(sourceIP, _ => new PacketStatistics());
                stats.TotalPackets++;
                stats.LastPacketTime = DateTime.Now;
                stats.TotalBytes += ipPacket.TotalLength;
            }
        }

        /// <summary>
        /// Очистка старой статистики пакетов
        /// </summary>
        private async Task CleanupPacketStatisticsAsync(CancellationToken cancellationToken)
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromMinutes(5), cancellationToken);

                    lock (_statsLock)
                    {
                        var cutoffTime = DateTime.Now.AddMinutes(-10);
                        var keysToRemove = _packetStats
                            .Where(kvp => kvp.Value.LastPacketTime < cutoffTime)
                            .Select(kvp => kvp.Key)
                            .ToList();

                        foreach (var key in keysToRemove)
                        {
                            _packetStats.TryRemove(key, out _);
                        }

                        if (keysToRemove.Count > 0)
                        {
                            _logger.LogDebug($"Очищена статистика для {keysToRemove.Count} IP адресов");
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Ошибка при очистке статистики пакетов");
                }
            }
        }

        public string[] GetNetworkInterfaces()
        {
            try
            {
                var devices = CaptureDeviceList.Instance;
                return devices.Select(d => d.Description).ToArray();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при получении сетевых интерфейсов");
                return new[] { "Any", "Ethernet", "Wi-Fi", "Loopback" };
            }
        }

        /// <summary>
        /// Получение детальной информации о всех сетевых интерфейсах
        /// </summary>
        public List<NetworkInterfaceInfo> GetDetailedNetworkInterfaces()
        {
            var interfaceList = new List<NetworkInterfaceInfo>();

            try
            {
                var devices = CaptureDeviceList.Instance;
                _logger.LogInformation($"Найдено {devices.Count} сетевых устройств");

                for (int i = 0; i < devices.Count; i++)
                {
                    var device = devices[i];
                    var interfaceInfo = new NetworkInterfaceInfo
                    {
                        Index = i,
                        Name = device.Name ?? $"Device_{i}",
                        Description = device.Description ?? "Неизвестное устройство",
                        IPAddress = GetDeviceIPAddress(device),
                        IsActive = IsDeviceActive(device),
                        InterfaceType = DetermineInterfaceType(device.Description),
                        IsSelected = IsInterfaceSelected(device.Description)
                    };

                    interfaceList.Add(interfaceInfo);
                    _logger.LogDebug($"Интерфейс {i}: {interfaceInfo.Description} ({interfaceInfo.IPAddress}) - {interfaceInfo.InterfaceType}");
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при получении детальной информации об интерфейсах");
            }

            return interfaceList;
        }

        /// <summary>
        /// Получение IP-адреса устройства
        /// </summary>
        private string GetDeviceIPAddress(ICaptureDevice device)
        {
            try
            {
                // Пытаемся получить IP из описания или других источников
                var description = device.Description?.ToLower() ?? "";

                // Для некоторых устройств IP может быть в описании
                if (description.Contains("127.0.0.1"))
                    return "127.0.0.1";

                // Пытаемся определить по типу интерфейса
                if (description.Contains("ethernet") || description.Contains("realtek"))
                {
                    // Для Ethernet пытаемся найти соответствующий IP из системы
                    var networkInterfaces = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces();
                    var ethInterface = networkInterfaces.FirstOrDefault(ni =>
                        ni.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Ethernet &&
                        ni.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up);

                    if (ethInterface != null)
                    {
                        var ipProps = ethInterface.GetIPProperties();
                        var ipv4 = ipProps.UnicastAddresses.FirstOrDefault(ip =>
                            ip.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork);
                        if (ipv4 != null)
                            return ipv4.Address.ToString();
                    }
                }

                return "Не определен";
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, $"Не удалось определить IP для устройства: {device.Description}");
                return "Не определен";
            }
        }

        /// <summary>
        /// Проверка активности устройства
        /// </summary>
        private bool IsDeviceActive(ICaptureDevice device)
        {
            try
            {
                // Простая проверка - можем ли мы открыть устройство
                device.Open(DeviceModes.Promiscuous, 100);
                device.Close();
                return true;
            }
            catch
            {
                return false;
            }
        }

        /// <summary>
        /// Определение типа интерфейса
        /// </summary>
        private string DetermineInterfaceType(string description)
        {
            if (string.IsNullOrEmpty(description))
                return "Неизвестный";

            var desc = description.ToLower();

            if (desc.Contains("loopback"))
                return "Loopback";
            if (desc.Contains("vpn") || desc.Contains("radmin") || desc.Contains("windscribe"))
                return "VPN";
            if (desc.Contains("vmware") || desc.Contains("virtualbox") || desc.Contains("hyper-v"))
                return "Виртуальный";
            if (desc.Contains("ethernet") || desc.Contains("realtek") || desc.Contains("intel"))
                return "Ethernet";
            if (desc.Contains("wi-fi") || desc.Contains("wireless") || desc.Contains("wifi"))
                return "Wi-Fi";
            if (desc.Contains("bluetooth"))
                return "Bluetooth";
            if (desc.Contains("teredo") || desc.Contains("tunnel"))
                return "Туннель";
            if (desc.Contains("wan miniport"))
                return "WAN";

            return "Другой";
        }

        /// <summary>
        /// Проверка, выбран ли интерфейс в конфигурации
        /// </summary>
        private bool IsInterfaceSelected(string description)
        {
            return _config.SelectedNetworkInterfaces.Any(selected =>
                description.Contains(selected, StringComparison.OrdinalIgnoreCase));
        }

        /// <summary>
        /// Установка сетевого интерфейса для мониторинга
        /// </summary>
        public void SetNetworkInterface(string interfaceName)
        {
            _config.NetworkInterface = interfaceName;
            _logger.LogInformation($"Установлен сетевой интерфейс: {interfaceName}");
        }

        /// <summary>
        /// Установка множественных интерфейсов для мониторинга
        /// </summary>
        public void SetSelectedNetworkInterfaces(List<string> selectedInterfaces)
        {
            _config.SelectedNetworkInterfaces = selectedInterfaces ?? new List<string>();

            _logger.LogInformation($"Установлено {_config.SelectedNetworkInterfaces.Count} интерфейсов для мониторинга:");
            foreach (var iface in _config.SelectedNetworkInterfaces)
            {
                _logger.LogInformation($"  - {iface}");
            }
        }

        /// <summary>
        /// Применение новых настроек интерфейсов без полного перезапуска
        /// </summary>
        public Task ApplyInterfaceSettingsAsync()
        {
            if (_isMonitoring)
            {
                _logger.LogInformation("Применение новых настроек интерфейсов...");

                // Останавливаем текущие устройства
                if (_captureDevices != null)
                {
                    foreach (var device in _captureDevices)
                    {
                        try
                        {
                            if (device.Started)
                            {
                                device.StopCapture();
                                device.Close();
                            }
                        }
                        catch (Exception ex)
                        {
                            _logger.LogWarning(ex, $"Ошибка при остановке устройства: {device.Description}");
                        }
                    }
                    _captureDevices.Clear();
                }

                // Перезапускаем с новыми настройками
                try
                {
                    var devices = CaptureDeviceList.Instance;
                    _captureDevices = SelectAllCaptureDevices(devices);

                    if (_captureDevices.Count == 0)
                    {
                        _logger.LogWarning("Не найдено устройств для мониторинга с новыми настройками");

                        // Полностью останавливаем мониторинг при 0 интерфейсах
                        if (_config.SelectedNetworkInterfaces.Count == 0)
                        {
                            _logger.LogInformation("Полная остановка мониторинга: выбрано 0 интерфейсов");
                            _cancellationTokenSource?.Cancel();
                            _isMonitoring = false;
                            MonitoringStatusChanged?.Invoke(this, "Мониторинг остановлен: не выбрано ни одного интерфейса");
                        }
                        return Task.CompletedTask;
                    }

                    // Запускаем новые устройства
                    foreach (var device in _captureDevices)
                    {
                        try
                        {
                            device.OnPacketArrival += OnPacketArrival;
                            device.Open(DeviceModes.Promiscuous, 1000);
                            device.Filter = "tcp or udp";
                            device.StartCapture();

                            _logger.LogInformation($"Перезапущен мониторинг: {device.Description}");
                        }
                        catch (Exception ex)
                        {
                            _logger.LogWarning(ex, $"Не удалось перезапустить мониторинг: {device.Description}");
                        }
                    }

                    var activeDevices = _captureDevices.Count(d => d.Started);
                    _logger.LogInformation($"Применены настройки: активно {activeDevices} из {_captureDevices.Count} устройств");
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Ошибка при применении новых настроек интерфейсов");
                }
            }
            else
            {
                _logger.LogInformation("Настройки интерфейсов сохранены и будут применены при следующем запуске мониторинга");
            }

            return Task.CompletedTask;
        }
    }

    /// <summary>
    /// Статистика пакетов для IP адреса
    /// </summary>
    public class PacketStatistics
    {
        public long TotalPackets { get; set; }
        public long TotalBytes { get; set; }
        public DateTime LastPacketTime { get; set; } = DateTime.Now;
        public DateTime FirstPacketTime { get; set; } = DateTime.Now;
    }
}
