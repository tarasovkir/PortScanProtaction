using System;
using System.ComponentModel;

namespace PortScanProtection.Models
{
    /// <summary>
    /// Типы сканирования nmap
    /// </summary>
    public enum NmapScanType
    {
        [Description("TCP SYN сканирование (-sS)")]
        TcpSyn,

        [Description("TCP Connect сканирование (-sT)")]
        TcpConnect,

        [Description("TCP FIN сканирование (-sF)")]
        TcpFin,

        [Description("TCP NULL сканирование (-sN)")]
        TcpNull,

        [Description("TCP Xmas сканирование (-sX)")]
        TcpXmas,

        [Description("TCP ACK сканирование (-sA)")]
        TcpAck,

        [Description("UDP сканирование (-sU)")]
        Udp,

        [Description("Комбинированное TCP+UDP (-sS -sU)")]
        Combined,

        [Description("Агрессивное сканирование (-A)")]
        Aggressive
    }

    /// <summary>
    /// Скорость сканирования nmap
    /// </summary>
    public enum NmapSpeed
    {
        [Description("Медленно (-T1)")]
        Slow,
        
        [Description("Средне (-T3)")]
        Medium,
        
        [Description("Быстро (-T4)")]
        Fast
    }

    /// <summary>
    /// Конфигурация теста nmap
    /// </summary>
    public class NmapTestConfiguration
    {
        /// <summary>
        /// Тип сканирования
        /// </summary>
        public NmapScanType ScanType { get; set; } = NmapScanType.TcpSyn;

        /// <summary>
        /// Целевой IP адрес
        /// </summary>
        public string TargetIP { get; set; } = "127.0.0.1";

        /// <summary>
        /// Диапазон портов
        /// </summary>
        public string PortRange { get; set; } = "1-100";

        /// <summary>
        /// Скорость сканирования
        /// </summary>
        public NmapSpeed Speed { get; set; } = NmapSpeed.Medium;

        /// <summary>
        /// Получить параметр сканирования для nmap
        /// </summary>
        public string GetScanParameter()
        {
            return ScanType switch
            {
                NmapScanType.TcpSyn => "-sS",
                NmapScanType.TcpConnect => "-sT",
                NmapScanType.TcpFin => "-sF",
                NmapScanType.TcpNull => "-sN",
                NmapScanType.TcpXmas => "-sX",
                NmapScanType.TcpAck => "-sA",
                NmapScanType.Udp => "-sU",
                NmapScanType.Combined => "-sS -sU",
                NmapScanType.Aggressive => "-A",
                _ => "-sT"
            };
        }

        /// <summary>
        /// Получить параметр скорости для nmap
        /// </summary>
        public string GetSpeedParameter()
        {
            return Speed switch
            {
                NmapSpeed.Slow => "-T1",
                NmapSpeed.Medium => "-T3",
                NmapSpeed.Fast => "-T4",
                _ => "-T3"
            };
        }

        /// <summary>
        /// Построить полную команду nmap
        /// </summary>
        public string BuildNmapCommand()
        {
            return $"{GetScanParameter()} {GetSpeedParameter()} -p {PortRange} {TargetIP}";
        }

        /// <summary>
        /// Описание конфигурации
        /// </summary>
        public string Description
        {
            get
            {
                var scanDesc = GetScanTypeDescription(ScanType);
                var speedDesc = GetSpeedDescription(Speed);
                return $"{scanDesc} на {TargetIP}, порты: {PortRange}, скорость: {speedDesc}";
            }
        }

        private static string GetScanTypeDescription(NmapScanType scanType)
        {
            var field = scanType.GetType().GetField(scanType.ToString());
            var attribute = (DescriptionAttribute)Attribute.GetCustomAttribute(field, typeof(DescriptionAttribute));
            return attribute?.Description ?? scanType.ToString();
        }

        private static string GetSpeedDescription(NmapSpeed speed)
        {
            var field = speed.GetType().GetField(speed.ToString());
            var attribute = (DescriptionAttribute)Attribute.GetCustomAttribute(field, typeof(DescriptionAttribute));
            return attribute?.Description ?? speed.ToString();
        }
    }

    /// <summary>
    /// Статус выполнения теста
    /// </summary>
    public enum TestStatus
    {
        [Description("Готов к запуску")]
        Ready,
        
        [Description("Выполняется")]
        Running,
        
        [Description("Завершен")]
        Completed,
        
        [Description("Отменен")]
        Cancelled,
        
        [Description("Ошибка")]
        Error
    }

    /// <summary>
    /// Результат выполнения теста
    /// </summary>
    public class TestResult
    {
        /// <summary>
        /// Конфигурация теста
        /// </summary>
        public NmapTestConfiguration Configuration { get; set; }

        /// <summary>
        /// Время начала теста
        /// </summary>
        public DateTime StartTime { get; set; }

        /// <summary>
        /// Время окончания теста
        /// </summary>
        public DateTime? EndTime { get; set; }

        /// <summary>
        /// Статус выполнения
        /// </summary>
        public TestStatus Status { get; set; } = TestStatus.Ready;

        /// <summary>
        /// Вывод nmap
        /// </summary>
        public string Output { get; set; } = string.Empty;

        /// <summary>
        /// Ошибки выполнения
        /// </summary>
        public string Errors { get; set; } = string.Empty;

        /// <summary>
        /// Код завершения процесса
        /// </summary>
        public int? ExitCode { get; set; }

        /// <summary>
        /// Длительность выполнения
        /// </summary>
        public TimeSpan Duration => (EndTime ?? DateTime.Now) - StartTime;

        /// <summary>
        /// Краткое описание результата
        /// </summary>
        public string Summary
        {
            get
            {
                var statusDesc = GetStatusDescription(Status);
                var duration = Duration.TotalSeconds;
                return $"Статус: {statusDesc}, Время: {duration:F1}с";
            }
        }

        private static string GetStatusDescription(TestStatus status)
        {
            var field = status.GetType().GetField(status.ToString());
            var attribute = (DescriptionAttribute)Attribute.GetCustomAttribute(field, typeof(DescriptionAttribute));
            return attribute?.Description ?? status.ToString();
        }
    }
}
