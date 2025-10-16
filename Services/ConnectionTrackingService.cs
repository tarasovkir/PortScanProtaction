using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using PortScanProtection.Models;

namespace PortScanProtection.Services
{
    /// <summary>
    /// Сервис отслеживания состояния сетевых соединений
    /// </summary>
    public class ConnectionTrackingService
    {
        private readonly ILogger<ConnectionTrackingService> _logger;
        private readonly ConcurrentDictionary<string, ConnectionInfo> _connections;
        private readonly SystemConfiguration _config;

        // Константы для TCP флагов
        private const byte SYN = 0x02;
        private const byte ACK = 0x10;
        private const byte FIN = 0x01;
        private const byte RST = 0x04;
        private const byte PSH = 0x08;

        public ConnectionTrackingService(ILogger<ConnectionTrackingService> logger, SystemConfiguration config)
        {
            _logger = logger;
            _config = config;
            _connections = new ConcurrentDictionary<string, ConnectionInfo>();

            // Запускаем задачу очистки старых соединений
            _ = Task.Run(CleanupOldConnectionsAsync);
        }

        /// <summary>
        /// Анализ пакета и определение состояния соединения
        /// </summary>
        public ConnectionAnalysisResult AnalyzePacket(IPAddress sourceIP, IPAddress destIP,
            int sourcePort, int destPort, string protocol, byte tcpFlags = 0)
        {
            var connectionKey = $"{sourceIP}:{sourcePort}->{destIP}:{destPort}:{protocol}";
            var now = DateTime.Now;

            // Проверяем, является ли это системным/сервисным трафиком
            if (IsSystemServicePort(destPort))
            {
                // Для системных портов используем упрощенный ключ без порта источника
                // чтобы избежать множественных событий для DNS, NTP и других сервисов
                connectionKey = $"{sourceIP}->system:{destPort}:{protocol}";
            }

            var connection = _connections.GetOrAdd(connectionKey, _ => new ConnectionInfo
            {
                SourceIP = sourceIP,
                DestinationIP = destIP,
                SourcePort = sourcePort,
                DestinationPort = destPort,
                Protocol = protocol,
                FirstSeen = now,
                LastSeen = now,
                PacketCount = 0,
                State = ConnectionState.New,
                IsDisplayed = false
            });

            lock (connection)
            {
                connection.LastSeen = now;
                connection.PacketCount++;

                var result = new ConnectionAnalysisResult
                {
                    ConnectionKey = connectionKey,
                    IsNewConnection = false,
                    ShouldDisplay = false,
                    ConnectionState = connection.State,
                    PacketCount = connection.PacketCount
                };

                // Анализируем TCP пакеты
                if (protocol.StartsWith("TCP"))
                {
                    result = AnalyzeTcpConnection(connection, tcpFlags, result);
                }
                // UDP пакеты всегда считаем новыми соединениями
                else if (protocol == "UDP")
                {
                    result = AnalyzeUdpConnection(connection, result);
                }

                return result;
            }
        }

        /// <summary>
        /// Анализ TCP соединения
        /// </summary>
        private ConnectionAnalysisResult AnalyzeTcpConnection(ConnectionInfo connection, byte flags,
            ConnectionAnalysisResult result)
        {
            var oldState = connection.State;

            // Проверяем флаги закрытия соединения в первую очередь
            if ((flags & RST) != 0)
            {
                // RST пакет - принудительное закрытие соединения
                connection.State = ConnectionState.Closed;
                result.ShouldDisplay = true; // Показываем сброшенные соединения для анализа
                result.IsNewConnection = false;
                _logger.LogDebug($"TCP соединение {connection.ConnectionKey}: RST получен, соединение закрыто");
            }
            else if ((flags & FIN) != 0)
            {
                // FIN пакет - корректное закрытие соединения
                if (connection.State == ConnectionState.Established || connection.State == ConnectionState.New)
                {
                    connection.State = ConnectionState.Closing;
                    result.ShouldDisplay = true; // Показываем начало закрытия
                    result.IsNewConnection = false;
                    _logger.LogDebug($"TCP соединение {connection.ConnectionKey}: FIN получен, начало закрытия");
                }
                else if (connection.State == ConnectionState.Closing)
                {
                    // Второй FIN - соединение полностью закрыто
                    connection.State = ConnectionState.Closed;
                    result.ShouldDisplay = false; // Не показываем повторно
                    result.IsNewConnection = false;
                    _logger.LogDebug($"TCP соединение {connection.ConnectionKey}: второй FIN, соединение закрыто");
                }
            }
            // Обрабатываем установление соединения только если оно не закрывается
            else if (connection.State != ConnectionState.Closing && connection.State != ConnectionState.Closed)
            {
                if ((flags & SYN) != 0 && (flags & ACK) == 0)
                {
                    // SYN пакет - новое соединение
                    connection.State = ConnectionState.New;
                    result.IsNewConnection = true;
                    result.ShouldDisplay = !connection.IsDisplayed;
                    connection.IsDisplayed = true;
                    _logger.LogDebug($"TCP соединение {connection.ConnectionKey}: SYN получен, новое соединение");
                }
                else if ((flags & SYN) != 0 && (flags & ACK) != 0)
                {
                    // SYN+ACK - ответ сервера
                    connection.State = ConnectionState.Established;
                    result.ShouldDisplay = false; // Обычно это исходящий трафик
                    _logger.LogDebug($"TCP соединение {connection.ConnectionKey}: SYN+ACK получен, соединение установлено");
                }
                else if ((flags & ACK) != 0 && (flags & SYN) == 0)
                {
                    // ACK пакет
                    if (connection.State == ConnectionState.New)
                    {
                        // Завершение 3-way handshake
                        connection.State = ConnectionState.Established;
                        result.ShouldDisplay = false;
                        _logger.LogDebug($"TCP соединение {connection.ConnectionKey}: ACK получен, handshake завершен");
                    }
                    else if (connection.State == ConnectionState.Closing)
                    {
                        // ACK на FIN - соединение закрыто
                        connection.State = ConnectionState.Closed;
                        result.ShouldDisplay = false;
                        _logger.LogDebug($"TCP соединение {connection.ConnectionKey}: ACK на FIN, соединение закрыто");
                    }
                    else
                    {
                        // Обычный ACK в установленном соединении
                        result.ShouldDisplay = false;
                    }
                }
                else if ((flags & PSH) != 0)
                {
                    // PSH пакет - передача данных в установленном соединении
                    if (connection.State == ConnectionState.New)
                    {
                        // Данные в новом соединении - считаем его установленным
                        connection.State = ConnectionState.Established;
                    }
                    result.ShouldDisplay = false;
                }
            }

            result.ConnectionState = connection.State;

            if (oldState != connection.State)
            {
                _logger.LogDebug($"TCP соединение {connection.ConnectionKey}: {oldState} -> {connection.State}, " +
                               $"флаги: 0x{flags:X2}, показать: {result.ShouldDisplay}");
            }

            return result;
        }

        /// <summary>
        /// Анализ UDP соединения
        /// </summary>
        private ConnectionAnalysisResult AnalyzeUdpConnection(ConnectionInfo connection,
            ConnectionAnalysisResult result)
        {
            // UDP не имеет состояний соединения, это datagram протокол
            if (connection.PacketCount == 1)
            {
                result.IsNewConnection = true;

                // Для системных портов показываем события реже
                if (IsSystemServicePort(connection.DestinationPort))
                {
                    result.ShouldDisplay = true; // Показываем первое обращение к системному порту
                }
                else
                {
                    result.ShouldDisplay = true; // Показываем все новые подключения к обычным портам
                }

                connection.IsDisplayed = true;
                // UDP не устанавливает соединения - оставляем как New для отличия от TCP
                connection.State = ConnectionState.New;
                _logger.LogDebug($"UDP пакет {connection.ConnectionKey}: первый пакет к порту {connection.DestinationPort}");
            }
            else
            {
                // Повторные UDP пакеты к тому же порту не показываем
                result.ShouldDisplay = false;
            }

            result.ConnectionState = connection.State;
            return result;
        }

        /// <summary>
        /// Проверка, является ли порт системным/сервисным
        /// </summary>
        private bool IsSystemServicePort(int port)
        {
            // Список известных системных портов, которые генерируют много обычного трафика
            var systemPorts = new HashSet<int>
            {
                53,   // DNS
                123,  // NTP (Network Time Protocol)
                67,   // DHCP Server
                68,   // DHCP Client
                137,  // NetBIOS Name Service
                138,  // NetBIOS Datagram Service
                139,  // NetBIOS Session Service
                445,  // SMB over IP
                5355, // LLMNR (Link-Local Multicast Name Resolution)
                1900, // UPnP SSDP
                3702, // WS-Discovery
                5353, // mDNS (Multicast DNS)
                427,  // SLP (Service Location Protocol)
                631   // IPP (Internet Printing Protocol)
            };

            return systemPorts.Contains(port);
        }

        /// <summary>
        /// Получение информации о соединении
        /// </summary>
        public ConnectionInfo GetConnectionInfo(string connectionKey)
        {
            return _connections.TryGetValue(connectionKey, out var connection) ? connection : null;
        }

        /// <summary>
        /// Получение всех соединений
        /// </summary>
        public List<ConnectionInfo> GetAllConnections()
        {
            return _connections.Values.ToList();
        }

        /// <summary>
        /// Получение статистики соединений
        /// </summary>
        public ConnectionStatistics GetStatistics()
        {
            var stats = new ConnectionStatistics();
            
            foreach (var connection in _connections.Values)
            {
                stats.TotalConnections++;
                
                switch (connection.State)
                {
                    case ConnectionState.New:
                        stats.NewConnections++;
                        break;
                    case ConnectionState.Established:
                        stats.EstablishedConnections++;
                        break;
                    case ConnectionState.Closing:
                        stats.ClosingConnections++;
                        break;
                    case ConnectionState.Closed:
                        stats.ClosedConnections++;
                        break;
                }

                if (connection.Protocol.StartsWith("TCP"))
                    stats.TcpConnections++;
                else if (connection.Protocol == "UDP")
                    stats.UdpConnections++;
            }

            return stats;
        }

        /// <summary>
        /// Очистка старых и закрытых соединений
        /// </summary>
        private async Task CleanupOldConnectionsAsync()
        {
            while (true)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(30)); // Проверяем каждые 30 секунд

                    var now = DateTime.Now;
                    var cutoffTime = now.AddMinutes(-10); // Удаляем соединения старше 10 минут
                    var keysToRemove = new List<string>();

                    foreach (var kvp in _connections)
                    {
                        var connection = kvp.Value;

                        // Автоматически закрываем TCP соединения без активности более 2 минут
                        if (connection.Protocol.StartsWith("TCP") &&
                            (connection.State == ConnectionState.New || connection.State == ConnectionState.Established) &&
                            connection.LastSeen < now.AddMinutes(-2))
                        {
                            _logger.LogDebug($"Автоматическое закрытие неактивного TCP соединения: {kvp.Key}");
                            connection.State = ConnectionState.Closed;
                        }

                        // Удаляем закрытые соединения через 30 секунд после закрытия
                        if (connection.State == ConnectionState.Closed &&
                            connection.LastSeen < now.AddSeconds(-30))
                        {
                            keysToRemove.Add(kvp.Key);
                        }
                        // Удаляем старые соединения в состоянии Closing через 2 минуты
                        else if (connection.State == ConnectionState.Closing &&
                                connection.LastSeen < now.AddMinutes(-2))
                        {
                            keysToRemove.Add(kvp.Key);
                        }
                        // Удаляем очень старые соединения
                        else if (connection.LastSeen < cutoffTime)
                        {
                            keysToRemove.Add(kvp.Key);
                        }
                        // Удаляем UDP соединения старше 2 минут (они не нужны в активных)
                        else if (connection.Protocol == "UDP" &&
                                connection.LastSeen < now.AddMinutes(-2))
                        {
                            keysToRemove.Add(kvp.Key);
                        }
                    }

                    foreach (var key in keysToRemove)
                    {
                        _connections.TryRemove(key, out _);
                    }

                    if (keysToRemove.Count > 0)
                    {
                        _logger.LogDebug($"Очищено {keysToRemove.Count} старых/закрытых соединений");
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Ошибка при очистке старых соединений");
                }
            }
        }
    }

    /// <summary>
    /// Результат анализа соединения
    /// </summary>
    public class ConnectionAnalysisResult
    {
        public string ConnectionKey { get; set; }
        public bool IsNewConnection { get; set; }
        public bool ShouldDisplay { get; set; }
        public ConnectionState ConnectionState { get; set; }
        public int PacketCount { get; set; }
    }

    /// <summary>
    /// Статистика соединений
    /// </summary>
    public class ConnectionStatistics
    {
        public int TotalConnections { get; set; }
        public int NewConnections { get; set; }
        public int EstablishedConnections { get; set; }
        public int ClosingConnections { get; set; }
        public int ClosedConnections { get; set; }
        public int TcpConnections { get; set; }
        public int UdpConnections { get; set; }
    }
}
