using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;

namespace PortScanProtection.Models
{
    /// <summary>
    /// Событие сетевой активности
    /// </summary>
    public class NetworkEvent
    {
        public DateTime Timestamp { get; set; }
        public IPAddress SourceIP { get; set; }
        public IPAddress DestinationIP { get; set; }
        public int SourcePort { get; set; }
        public int DestinationPort { get; set; }
        public string Protocol { get; set; }
        public NetworkEventType EventType { get; set; }
        public string Description { get; set; }
        public bool IsBlocked { get; set; }
        public bool IsNewConnection { get; set; } = true; // Новое поле для определения новых соединений
        public int PacketCount { get; set; } = 1; // Количество пакетов в этом соединении

        // Новые поля для расширенного формата
        public string NetworkInterface { get; set; } = "Unknown"; // Сетевой интерфейс
        public string TcpFlags { get; set; } = ""; // TCP флаги в читаемом виде
        public string ConnectionStatus { get; set; } = "New"; // Статус соединения

        /// <summary>
        /// IP адрес источника в строковом формате для отображения в UI
        /// </summary>
        public string SourceIPString => SourceIP?.ToString() ?? "Unknown";

        /// <summary>
        /// IP адрес назначения в строковом формате для отображения в UI
        /// </summary>
        public string DestinationIPString => DestinationIP?.ToString() ?? "Unknown";

        /// <summary>
        /// Базовый протокол (только TCP или UDP) для отображения
        /// </summary>
        public string BaseProtocol
        {
            get
            {
                if (string.IsNullOrEmpty(Protocol))
                    return "Unknown";

                if (Protocol.StartsWith("TCP"))
                    return "TCP";

                if (Protocol == "UDP")
                    return "UDP";

                return Protocol;
            }
        }

        /// <summary>
        /// Краткое описание события для отображения
        /// </summary>
        public string EventDescription => GetEventDescription();

        /// <summary>
        /// Получить краткое описание события
        /// </summary>
        private string GetEventDescription()
        {
            return EventType switch
            {
                NetworkEventType.PortScan => "Сканирование портов",
                NetworkEventType.SuspiciousActivity => "Подозрительная активность",
                NetworkEventType.Blocked => "Заблокировано",
                NetworkEventType.Allowed => "Разрешено",
                _ => GetPortServiceDescription(DestinationPort)
            };
        }

        /// <summary>
        /// Получить описание сервиса по порту
        /// </summary>
        private string GetPortServiceDescription(int port)
        {
            return port switch
            {
                53 => "DNS",
                80 => "HTTP",
                443 => "HTTPS",
                21 => "FTP",
                22 => "SSH",
                23 => "Telnet",
                25 => "SMTP",
                110 => "POP3",
                143 => "IMAP",
                993 => "IMAPS",
                995 => "POP3S",
                123 => "NTP",
                137 => "NetBIOS",
                445 => "SMB",
                3389 => "RDP",
                5355 => "LLMNR",
                1900 => "UPnP",
                5353 => "mDNS",
                _ => $"Port {port}"
            };
        }
    }

    /// <summary>
    /// Типы сетевых событий
    /// </summary>
    public enum NetworkEventType
    {
        Normal,
        PortScan,
        SuspiciousActivity,
        Blocked,
        Allowed
    }

    /// <summary>
    /// IP-адрес в белом списке
    /// </summary>
    public class WhitelistedIP
    {
        public int Id { get; set; }
        public IPAddress IPAddress { get; set; }
        public string Description { get; set; }
        public DateTime AddedDate { get; set; }
        public string AddedBy { get; set; }
        public bool IsActive { get; set; }
    }

    /// <summary>
    /// IP-адрес в черном списке
    /// </summary>
    public class BlacklistedIP
    {
        public int Id { get; set; }
        public IPAddress IPAddress { get; set; }
        public string Reason { get; set; }
        public DateTime BlockedDate { get; set; }
        public DateTime? ExpiryDate { get; set; }
        public int ScanAttempts { get; set; }
        public bool IsActive { get; set; }
    }

    /// <summary>
    /// Статистика системы
    /// </summary>
    public class SystemStatistics
    {
        public long TotalPacketsProcessed { get; set; }
        public int SuspiciousEvents { get; set; }
        public int WhitelistedIPs { get; set; }
        public int BlacklistedIPs { get; set; }
        public int BlockedAttempts { get; set; }
        public DateTime LastUpdate { get; set; }
    }

    /// <summary>
    /// Конфигурация системы
    /// </summary>
    public class SystemConfiguration
    {
        public bool MonitoringEnabled { get; set; } = true;
        public bool AutoBlockEnabled { get; set; } = true;
        public bool SoundNotifications { get; set; } = false;
        public int ScanThreshold { get; set; } = 60;
        public int TimeWindowSeconds { get; set; } = 30;
        public int BlockDurationHours { get; set; } = 24;
        public string LogLevel { get; set; } = "Information";
        public string NetworkInterface { get; set; } = "Any";
        public List<string> SelectedNetworkInterfaces { get; set; } = new List<string>();
        public bool UseMultipleInterfaces { get; set; } = true;
    }

    /// <summary>
    /// Информация о сетевом интерфейсе
    /// </summary>
    public class NetworkInterfaceInfo
    {
        public string Name { get; set; }
        public string Description { get; set; }
        public string IPAddress { get; set; }
        public bool IsActive { get; set; }
        public bool IsSelected { get; set; }
        public string InterfaceType { get; set; }
        public int Index { get; set; }
    }

    /// <summary>
    /// Состояние TCP соединения
    /// </summary>
    public enum ConnectionState
    {
        New,           // Новое соединение (SYN)
        Established,   // Установленное соединение (ACK, PSH)
        Closing,       // Закрывающееся соединение (FIN)
        Closed         // Закрытое соединение
    }

    /// <summary>
    /// Информация о соединении для отслеживания состояния
    /// </summary>
    public class ConnectionInfo
    {
        public IPAddress SourceIP { get; set; }
        public IPAddress DestinationIP { get; set; }
        public int SourcePort { get; set; }
        public int DestinationPort { get; set; }
        public string Protocol { get; set; }
        public ConnectionState State { get; set; }
        public DateTime FirstSeen { get; set; }
        public DateTime LastSeen { get; set; }
        public int PacketCount { get; set; }
        public bool IsDisplayed { get; set; } // Отображено ли в UI

        /// <summary>
        /// Базовый протокол (TCP или UDP) для отображения в UI
        /// </summary>
        public string BaseProtocol
        {
            get
            {
                if (string.IsNullOrEmpty(Protocol))
                    return "Unknown";

                if (Protocol.StartsWith("TCP"))
                    return "TCP";

                if (Protocol == "UDP")
                    return "UDP";

                return Protocol;
            }
        }

        /// <summary>
        /// Время жизни соединения (от первого до последнего пакета)
        /// </summary>
        public TimeSpan Duration => LastSeen - FirstSeen;

        /// <summary>
        /// Реальное время жизни соединения (от установления до текущего момента)
        /// </summary>
        public TimeSpan RealDuration => DateTime.Now - FirstSeen;

        /// <summary>
        /// Время жизни соединения в удобном для отображения формате (умный подход)
        /// </summary>
        public string DurationFormatted
        {
            get
            {
                var now = DateTime.Now;
                var timeSinceLastActivity = now - LastSeen;

                TimeSpan duration;

                // Если соединение закрыто - показываем время до закрытия
                if (State == ConnectionState.Closed || State == ConnectionState.Closing)
                {
                    duration = Duration; // Время от первого до последнего пакета
                }
                // Если последняя активность была недавно (менее 30 секунд) - показываем реальное время
                else if (timeSinceLastActivity.TotalSeconds < 30)
                {
                    duration = RealDuration; // Время от установления до сейчас
                }
                // Если давно нет активности - показываем время до последней активности + индикатор
                else
                {
                    duration = Duration; // Время от первого до последнего пакета
                }

                if (duration.TotalDays >= 1)
                    return $"{(int)duration.TotalDays}д {duration.Hours:D2}:{duration.Minutes:D2}:{duration.Seconds:D2}";
                else if (duration.TotalHours >= 1)
                    return $"{duration.Hours:D2}:{duration.Minutes:D2}:{duration.Seconds:D2}";
                else
                    return $"{duration.Minutes:D2}:{duration.Seconds:D2}";
            }
        }

        /// <summary>
        /// Уникальный ключ соединения
        /// </summary>
        public string ConnectionKey => $"{SourceIP}:{SourcePort}->{DestinationIP}:{DestinationPort}:{Protocol}";
    }
}
