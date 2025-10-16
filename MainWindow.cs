using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Media;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Extensions.Logging;
using PortScanProtection.Models;
using PortScanProtection.Services;

namespace PortScanProtection
{
    /// <summary>
    /// Главное окно приложения с полной функциональностью
    /// </summary>
    public partial class MainWindow : Window, INotifyPropertyChanged
    {
        private readonly ILogger<MainWindow> _logger;
        private readonly NetworkMonitoringService _networkMonitoringService;
        private readonly PortScanDetectionService _portScanDetectionService;
        private readonly IPManagementService _ipManagementService;
        private readonly ConnectionTrackingService _connectionTrackingService;
        private readonly NmapTestingService _nmapTestingService;
        private readonly FirewallManager _firewallManager;
        private readonly SystemConfiguration _config;

        // Коллекции для привязки данных
        public ObservableCollection<NetworkEvent> RecentEvents { get; } = new();
        public ObservableCollection<NetworkEvent> FilteredEvents { get; } = new();
        public ObservableCollection<WhitelistedIP> WhitelistedIPs { get; } = new();
        public ObservableCollection<BlacklistedIP> BlacklistedIPs { get; } = new();
        public ObservableCollection<ConnectionInfo> ActiveConnections { get; } = new();

        // Поля для фильтрации событий
        private string _ipFilter = string.Empty;

        // Свойства для привязки

        private bool _isMonitoring = false;
        public bool IsMonitoring
        {
            get => _isMonitoring;
            set
            {
                _isMonitoring = value;
                OnPropertyChanged(nameof(IsMonitoring));
                OnPropertyChanged(nameof(MonitoringStatusText));
                OnPropertyChanged(nameof(StartButtonText));
            }
        }

        public string MonitoringStatusText => IsMonitoring ? "Активен" : "Остановлен";
        public string StartButtonText => IsMonitoring ? "Остановить" : "Запустить";

        // Элементы интерфейса
        private TabControl _mainTabControl;
        private TextBlock _statusText;
        private Button _startStopButton;
        private ListBox _eventsListBox;
        private DataGrid _connectionsDataGrid;
        private ListBox _whitelistBox;
        private ListBox _blacklistBox;
        private TextBox _newIPTextBox;
        private CheckBox _autoBlockEnabledCheck;
        private CheckBox _soundNotificationsCheck;
        private TextBox _scanThresholdTextBox;
        private TextBox _timeWindowTextBox;
        private TextBox _blockDurationTextBox;
        private ScrollViewer _interfaceListScrollViewer;
        private StackPanel _interfaceListPanel;
        private Button _refreshInterfacesButton;
        private Button _applyInterfaceSettingsButton;

        // Элементы тестирования
        private ComboBox _scanTypeComboBox;
        private TextBox _targetIPTextBox;
        private TextBox _portsTextBox;
        private ComboBox _speedComboBox;
        private Button _startTestButton;
        private Button _stopTestButton;
        private TextBlock _testStatusText;
        private TextBox _testOutputTextBox;

        public event PropertyChangedEventHandler PropertyChanged;

        public MainWindow(
            ILogger<MainWindow> logger,
            NetworkMonitoringService networkMonitoringService,
            PortScanDetectionService portScanDetectionService,
            IPManagementService ipManagementService,
            ConnectionTrackingService connectionTrackingService,
            NmapTestingService nmapTestingService,
            FirewallManager firewallManager,
            SystemConfiguration config)
        {
            _logger = logger;
            _networkMonitoringService = networkMonitoringService;
            _portScanDetectionService = portScanDetectionService;
            _ipManagementService = ipManagementService;
            _connectionTrackingService = connectionTrackingService;
            _nmapTestingService = nmapTestingService;
            _firewallManager = firewallManager;
            _config = config;

            // Настраиваем связь между сервисами для сброса флага сканера при разблокировке
            _ipManagementService.SetPortScanDetectionService(_portScanDetectionService);

            // Устанавливаем выборочный мониторинг по умолчанию
            _config.UseMultipleInterfaces = true;

            InitializeComponent();
            InitializeEventHandlers();

            // Обновляем состояние кнопки запуска
            UpdateStartButtonState();

            // Асинхронная инициализация
            _ = InitializeAsync();

            StartPeriodicUpdates();
        }

        private async Task InitializeAsync()
        {
            try
            {
                // Инициализируем IPManagementService
                await _ipManagementService.InitializeAsync();

                // Загружаем начальные данные
                LoadInitialData();
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при асинхронной инициализации");
            }
        }

        private void InitializeComponent()
        {
            Title = "Port Scan Protection System";
            Width = 1200;
            Height = 800;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = new SolidColorBrush(Color.FromRgb(245, 245, 245));

            var mainGrid = new Grid();
            mainGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            mainGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            mainGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            // Заголовок с кнопками управления
            var headerPanel = CreateHeaderPanel();
            Grid.SetRow(headerPanel, 0);
            mainGrid.Children.Add(headerPanel);

            // Основное содержимое
            _mainTabControl = CreateMainTabControl();
            Grid.SetRow(_mainTabControl, 1);
            mainGrid.Children.Add(_mainTabControl);

            // Статусная строка
            var statusBar = CreateStatusBar();
            Grid.SetRow(statusBar, 2);
            mainGrid.Children.Add(statusBar);

            Content = mainGrid;
        }

        private Border CreateHeaderPanel()
        {
            var border = new Border
            {
                Background = new SolidColorBrush(Color.FromRgb(33, 150, 243)),
                Padding = new Thickness(20, 15, 20, 15)
            };

            var panel = new StackPanel
            {
                Orientation = Orientation.Horizontal
            };

            panel.Children.Add(new TextBlock
            {
                Text = "Port Scan Protection System",
                FontSize = 24,
                FontWeight = FontWeights.Bold,
                Foreground = Brushes.White,
                VerticalAlignment = VerticalAlignment.Center
            });

            // Кнопки управления
            var buttonPanel = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin = new Thickness(20, 0, 0, 0)
            };

            _startStopButton = new Button
            {
                Content = StartButtonText,
                Padding = new Thickness(20, 8, 20, 8),
                Margin = new Thickness(10, 0, 0, 0),
                FontWeight = FontWeights.Bold
            };
            _startStopButton.Click += StartStopButton_Click;
            buttonPanel.Children.Add(_startStopButton);

            panel.Children.Add(buttonPanel);
            border.Child = panel;
            return border;
        }

        private TabControl CreateMainTabControl()
        {
            var tabControl = new TabControl { Margin = new Thickness(20, 10, 20, 10) };

            // Вкладка мониторинга
            var monitoringTab = new TabItem
            {
                Header = "📊 Мониторинг",
                Content = CreateMonitoringContent()
            };
            tabControl.Items.Add(monitoringTab);

            // Вкладка управления IP
            var ipManagementTab = new TabItem
            {
                Header = "🌐 Управление IP",
                Content = CreateIPManagementContent()
            };
            tabControl.Items.Add(ipManagementTab);

            // Вкладка настроек
            var settingsTab = new TabItem
            {
                Header = "⚙️ Настройки",
                Content = CreateSettingsContent()
            };
            tabControl.Items.Add(settingsTab);

            // Вкладка тестирования
            var testingTab = new TabItem
            {
                Header = "🧪 Тестирование",
                Content = CreateTestingContent()
            };
            tabControl.Items.Add(testingTab);

            return tabControl;
        }

        private UIElement CreateMonitoringContent()
        {
            var grid = new Grid { Margin = new Thickness(20) };
            grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // Открытые соединения
            var connectionsPanel = CreateActiveConnectionsPanel();
            Grid.SetRow(connectionsPanel, 0);
            grid.Children.Add(connectionsPanel);

            // События
            var eventsPanel = new StackPanel { Margin = new Thickness(0, 20, 0, 0) };

            // Заголовок и фильтр
            var headerPanel = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 10) };
            headerPanel.Children.Add(new TextBlock
            {
                Text = "Последние события:",
                FontSize = 16,
                FontWeight = FontWeights.Bold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 20, 0)
            });

            // Поле фильтрации по IP
            headerPanel.Children.Add(new TextBlock
            {
                Text = "Фильтр по IP:",
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 5, 0)
            });

            var ipFilterTextBox = new TextBox
            {
                Width = 150,
                Height = 25,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 10, 0)
            };
            ipFilterTextBox.TextChanged += OnIpFilterChanged;
            headerPanel.Children.Add(ipFilterTextBox);

            // Кнопка очистки фильтра
            var clearFilterButton = new Button
            {
                Content = "Очистить",
                Width = 70,
                Height = 25,
                VerticalAlignment = VerticalAlignment.Center
            };
            clearFilterButton.Click += (s, e) =>
            {
                ipFilterTextBox.Text = string.Empty;
            };
            headerPanel.Children.Add(clearFilterButton);

            eventsPanel.Children.Add(headerPanel);

            // Добавляем заголовки колонок
            var columnHeadersGrid = CreateColumnHeaders();
            eventsPanel.Children.Add(columnHeadersGrid);

            _eventsListBox = new ListBox
            {
                Height = 300,
                ItemTemplate = CreateEventItemTemplate(),
                Background = Brushes.White,
                BorderBrush = Brushes.LightGray,
                BorderThickness = new Thickness(1),
                AlternationCount = 2 // Для чередующихся цветов строк
            };

            // Добавляем стиль для чередующихся строк
            var listBoxItemStyle = new Style(typeof(ListBoxItem));
            listBoxItemStyle.Setters.Add(new Setter(ListBoxItem.PaddingProperty, new Thickness(0)));
            listBoxItemStyle.Setters.Add(new Setter(ListBoxItem.MarginProperty, new Thickness(0)));

            // Триггер для четных строк
            var evenTrigger = new Trigger
            {
                Property = ItemsControl.AlternationIndexProperty,
                Value = 0
            };
            evenTrigger.Setters.Add(new Setter(ListBoxItem.BackgroundProperty, Brushes.White));
            listBoxItemStyle.Triggers.Add(evenTrigger);

            // Триггер для нечетных строк
            var oddTrigger = new Trigger
            {
                Property = ItemsControl.AlternationIndexProperty,
                Value = 1
            };
            oddTrigger.Setters.Add(new Setter(ListBoxItem.BackgroundProperty, new SolidColorBrush(Color.FromRgb(248, 248, 248))));
            listBoxItemStyle.Triggers.Add(oddTrigger);

            _eventsListBox.ItemContainerStyle = listBoxItemStyle;

            // Настройка виртуализации для лучшей производительности
            VirtualizingPanel.SetIsVirtualizing(_eventsListBox, true);
            VirtualizingPanel.SetVirtualizationMode(_eventsListBox, VirtualizationMode.Recycling);
            ScrollViewer.SetCanContentScroll(_eventsListBox, true);
            _eventsListBox.ItemsSource = FilteredEvents; // Используем отфильтрованные события
            eventsPanel.Children.Add(_eventsListBox);

            Grid.SetRow(eventsPanel, 1);
            grid.Children.Add(eventsPanel);

            return grid;
        }

        private UIElement CreateActiveConnectionsPanel()
        {
            var panel = new StackPanel();

            panel.Children.Add(new TextBlock
            {
                Text = "Открытые активные сетевые соединения",
                FontSize = 16,
                FontWeight = FontWeights.Bold,
                Margin = new Thickness(0, 0, 0, 10)
            });

            _connectionsDataGrid = new DataGrid
            {
                Height = 300,
                AutoGenerateColumns = false,
                IsReadOnly = true,
                CanUserAddRows = false,
                CanUserDeleteRows = false,
                CanUserReorderColumns = true,
                CanUserResizeColumns = true,
                CanUserSortColumns = true,
                GridLinesVisibility = DataGridGridLinesVisibility.Horizontal,
                HeadersVisibility = DataGridHeadersVisibility.Column
            };

            // Настройка колонок
            _connectionsDataGrid.Columns.Add(new DataGridTextColumn
            {
                Header = "IP источника",
                Binding = new Binding("SourceIP"),
                Width = new DataGridLength(120)
            });

            _connectionsDataGrid.Columns.Add(new DataGridTextColumn
            {
                Header = "Порт источника",
                Binding = new Binding("SourcePort"),
                Width = new DataGridLength(100)
            });

            _connectionsDataGrid.Columns.Add(new DataGridTextColumn
            {
                Header = "IP назначения",
                Binding = new Binding("DestinationIP"),
                Width = new DataGridLength(120)
            });

            _connectionsDataGrid.Columns.Add(new DataGridTextColumn
            {
                Header = "Порт назначения",
                Binding = new Binding("DestinationPort"),
                Width = new DataGridLength(100)
            });

            _connectionsDataGrid.Columns.Add(new DataGridTextColumn
            {
                Header = "Протокол",
                Binding = new Binding("BaseProtocol"),
                Width = new DataGridLength(80)
            });

            _connectionsDataGrid.Columns.Add(new DataGridTextColumn
            {
                Header = "Состояние",
                Binding = new Binding("State"),
                Width = new DataGridLength(100)
            });

            _connectionsDataGrid.Columns.Add(new DataGridTextColumn
            {
                Header = "Время установления",
                Binding = new Binding("FirstSeen") { StringFormat = "HH:mm:ss" },
                Width = new DataGridLength(120)
            });

            _connectionsDataGrid.Columns.Add(new DataGridTextColumn
            {
                Header = "Время жизни",
                Binding = new Binding("DurationFormatted"),
                Width = new DataGridLength(100)
            });

            _connectionsDataGrid.Columns.Add(new DataGridTextColumn
            {
                Header = "Пакетов",
                Binding = new Binding("PacketCount"),
                Width = new DataGridLength(80)
            });

            _connectionsDataGrid.ItemsSource = ActiveConnections;
            panel.Children.Add(_connectionsDataGrid);

            return panel;
        }



        private Grid CreateColumnHeaders()
        {
            var grid = new Grid
            {
                Background = Brushes.LightGray,
                Margin = new Thickness(0, 5, 0, 2),
                Height = 25
            };

            // Определяем те же колонки что и в шаблоне
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(90) }); // Время
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(120) }); // IP источника
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(100) }); // Порт источника
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(110) }); // Порт назначения
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(70) }); // Протокол
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(160) }); // Интерфейс (увеличено с 80 до 160)
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(70) }); // Статус
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(80) }); // Флаги
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) }); // Описание

            // Создаем заголовки
            var headers = new[]
            {
                "Время", "IP источника", "Порт источника", "Порт назначения", "Протокол", "Интерфейс", "Статус", "Флаги", "Описание"
            };

            for (int i = 0; i < headers.Length; i++)
            {
                var header = new TextBlock
                {
                    Text = headers[i],
                    FontWeight = FontWeights.Bold,
                    FontSize = 11,
                    Foreground = Brushes.DarkSlateGray,
                    HorizontalAlignment = HorizontalAlignment.Center,
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(2, 0, 2, 0)
                };
                Grid.SetColumn(header, i);
                grid.Children.Add(header);
            }

            return grid;
        }

        private DataTemplate CreateEventItemTemplate()
        {
            // Создаем табличный шаблон с фиксированными колонками
            var factory = new FrameworkElementFactory(typeof(Grid));
            factory.SetValue(Grid.MarginProperty, new Thickness(0, 1, 0, 1));

            // Определяем колонки с фиксированной шириной
            var colDef1 = new FrameworkElementFactory(typeof(ColumnDefinition));
            colDef1.SetValue(ColumnDefinition.WidthProperty, new GridLength(90)); // Время
            factory.AppendChild(colDef1);

            var colDef2 = new FrameworkElementFactory(typeof(ColumnDefinition));
            colDef2.SetValue(ColumnDefinition.WidthProperty, new GridLength(120)); // IP источника
            factory.AppendChild(colDef2);

            var colDef3 = new FrameworkElementFactory(typeof(ColumnDefinition));
            colDef3.SetValue(ColumnDefinition.WidthProperty, new GridLength(100)); // Порт источника
            factory.AppendChild(colDef3);

            var colDef4 = new FrameworkElementFactory(typeof(ColumnDefinition));
            colDef4.SetValue(ColumnDefinition.WidthProperty, new GridLength(110)); // Порт назначения
            factory.AppendChild(colDef4);

            var colDef5 = new FrameworkElementFactory(typeof(ColumnDefinition));
            colDef5.SetValue(ColumnDefinition.WidthProperty, new GridLength(70)); // Протокол
            factory.AppendChild(colDef5);

            var colDef6 = new FrameworkElementFactory(typeof(ColumnDefinition));
            colDef6.SetValue(ColumnDefinition.WidthProperty, new GridLength(160)); // Интерфейс (увеличено с 80 до 160)
            factory.AppendChild(colDef6);

            var colDef7 = new FrameworkElementFactory(typeof(ColumnDefinition));
            colDef7.SetValue(ColumnDefinition.WidthProperty, new GridLength(70)); // Статус
            factory.AppendChild(colDef7);

            var colDef8 = new FrameworkElementFactory(typeof(ColumnDefinition));
            colDef8.SetValue(ColumnDefinition.WidthProperty, new GridLength(80)); // Флаги
            factory.AppendChild(colDef8);

            var colDef9 = new FrameworkElementFactory(typeof(ColumnDefinition));
            colDef9.SetValue(ColumnDefinition.WidthProperty, new GridLength(1, GridUnitType.Star)); // Описание
            factory.AppendChild(colDef9);

            // Время
            var timeFactory = new FrameworkElementFactory(typeof(TextBlock));
            timeFactory.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding("Timestamp")
            {
                StringFormat = "HH:mm:ss.fff"
            });
            timeFactory.SetValue(Grid.ColumnProperty, 0);
            timeFactory.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            timeFactory.SetValue(TextBlock.FontFamilyProperty, new FontFamily("Consolas"));
            timeFactory.SetValue(TextBlock.ForegroundProperty, Brushes.DarkBlue);
            timeFactory.SetValue(TextBlock.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            timeFactory.SetValue(TextBlock.MarginProperty, new Thickness(2, 0, 2, 0));
            factory.AppendChild(timeFactory);

            // IP источника
            var sourceIpFactory = new FrameworkElementFactory(typeof(TextBlock));
            sourceIpFactory.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding("SourceIPString"));
            sourceIpFactory.SetValue(Grid.ColumnProperty, 1);
            sourceIpFactory.SetValue(TextBlock.FontFamilyProperty, new FontFamily("Consolas"));
            sourceIpFactory.SetValue(TextBlock.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            sourceIpFactory.SetValue(TextBlock.MarginProperty, new Thickness(2, 0, 2, 0));
            factory.AppendChild(sourceIpFactory);

            // Порт источника
            var sourcePortFactory = new FrameworkElementFactory(typeof(TextBlock));
            sourcePortFactory.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding("SourcePort"));
            sourcePortFactory.SetValue(Grid.ColumnProperty, 2);
            sourcePortFactory.SetValue(TextBlock.FontFamilyProperty, new FontFamily("Consolas"));
            sourcePortFactory.SetValue(TextBlock.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            sourcePortFactory.SetValue(TextBlock.MarginProperty, new Thickness(2, 0, 2, 0));
            factory.AppendChild(sourcePortFactory);

            // Порт назначения
            var destPortFactory = new FrameworkElementFactory(typeof(TextBlock));
            destPortFactory.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding("DestinationPort"));
            destPortFactory.SetValue(Grid.ColumnProperty, 3);
            destPortFactory.SetValue(TextBlock.FontFamilyProperty, new FontFamily("Consolas"));
            destPortFactory.SetValue(TextBlock.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            destPortFactory.SetValue(TextBlock.MarginProperty, new Thickness(2, 0, 2, 0));
            factory.AppendChild(destPortFactory);

            // Протокол
            var protocolFactory = new FrameworkElementFactory(typeof(TextBlock));
            protocolFactory.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding("BaseProtocol"));
            protocolFactory.SetValue(Grid.ColumnProperty, 4);
            protocolFactory.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
            protocolFactory.SetValue(TextBlock.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            protocolFactory.SetValue(TextBlock.MarginProperty, new Thickness(2, 0, 2, 0));
            factory.AppendChild(protocolFactory);

            // Интерфейс
            var interfaceFactory = new FrameworkElementFactory(typeof(TextBlock));
            interfaceFactory.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding("NetworkInterface"));
            interfaceFactory.SetValue(Grid.ColumnProperty, 5);
            interfaceFactory.SetValue(TextBlock.FontStyleProperty, FontStyles.Italic);
            interfaceFactory.SetValue(TextBlock.ForegroundProperty, Brushes.Gray);
            interfaceFactory.SetValue(TextBlock.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            interfaceFactory.SetValue(TextBlock.MarginProperty, new Thickness(2, 0, 2, 0));
            factory.AppendChild(interfaceFactory);

            // Статус с цветовым кодированием
            var statusFactory = new FrameworkElementFactory(typeof(TextBlock));
            statusFactory.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding("ConnectionStatus"));
            statusFactory.SetValue(Grid.ColumnProperty, 6);
            statusFactory.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            statusFactory.SetValue(TextBlock.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            statusFactory.SetBinding(TextBlock.ForegroundProperty, new System.Windows.Data.Binding("ConnectionStatus")
            {
                Converter = new ConnectionStatusToColorConverter()
            });
            statusFactory.SetValue(TextBlock.MarginProperty, new Thickness(2, 0, 2, 0));
            factory.AppendChild(statusFactory);

            // TCP флаги
            var flagsFactory = new FrameworkElementFactory(typeof(TextBlock));
            flagsFactory.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding("TcpFlags"));
            flagsFactory.SetValue(Grid.ColumnProperty, 7);
            flagsFactory.SetValue(TextBlock.FontFamilyProperty, new FontFamily("Consolas"));
            flagsFactory.SetValue(TextBlock.FontWeightProperty, FontWeights.SemiBold);
            flagsFactory.SetValue(TextBlock.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            flagsFactory.SetValue(TextBlock.ForegroundProperty, Brushes.DarkMagenta);
            flagsFactory.SetValue(TextBlock.MarginProperty, new Thickness(2, 0, 2, 0));
            factory.AppendChild(flagsFactory);

            // Описание
            var descFactory = new FrameworkElementFactory(typeof(TextBlock));
            descFactory.SetBinding(TextBlock.TextProperty, new System.Windows.Data.Binding("EventDescription"));
            descFactory.SetValue(Grid.ColumnProperty, 8);
            descFactory.SetValue(TextBlock.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            descFactory.SetValue(TextBlock.MarginProperty, new Thickness(2, 0, 2, 0));
            factory.AppendChild(descFactory);

            return new DataTemplate { VisualTree = factory };
        }

        private Border CreateStatusBar()
        {
            var border = new Border
            {
                Background = new SolidColorBrush(Color.FromRgb(224, 224, 224)),
                Padding = new Thickness(20, 10, 20, 10)
            };

            var panel = new StackPanel { Orientation = Orientation.Horizontal };
            
            _statusText = new TextBlock
            {
                Text = $"Статус: {MonitoringStatusText} | Готов к работе",
                FontWeight = FontWeights.SemiBold
            };
            panel.Children.Add(_statusText);

            panel.Children.Add(new TextBlock
            {
                Text = $" | {DateTime.Now:dd.MM.yyyy HH:mm:ss}",
                Margin = new Thickness(20, 0, 0, 0)
            });

            border.Child = panel;
            return border;
        }

        private UIElement CreateIPManagementContent()
        {
            var grid = new Grid { Margin = new Thickness(20) };
            grid.ColumnDefinitions.Add(new ColumnDefinition());
            grid.ColumnDefinitions.Add(new ColumnDefinition());

            // Белый список
            var whitelistPanel = new StackPanel { Margin = new Thickness(0, 0, 10, 0) };
            whitelistPanel.Children.Add(new TextBlock
            {
                Text = "Белый список",
                FontSize = 16,
                FontWeight = FontWeights.Bold,
                Margin = new Thickness(0, 0, 0, 5)
            });

            whitelistPanel.Children.Add(new TextBlock
            {
                Text = "IP адреса, которые НЕ проверяются на сканирование портов",
                FontSize = 12,
                FontStyle = FontStyles.Italic,
                Foreground = Brushes.DarkGreen,
                Margin = new Thickness(0, 0, 0, 10)
            });

            _whitelistBox = new ListBox { Height = 300 };
            _whitelistBox.ItemsSource = WhitelistedIPs;

            // Настраиваем шаблон отображения для белого списка
            var whitelistTemplate = new DataTemplate();
            var whitelistFactory = new FrameworkElementFactory(typeof(StackPanel));
            whitelistFactory.SetValue(StackPanel.OrientationProperty, Orientation.Vertical);

            var ipFactory = new FrameworkElementFactory(typeof(TextBlock));
            ipFactory.SetBinding(TextBlock.TextProperty, new Binding("IPAddress"));
            ipFactory.SetValue(TextBlock.FontWeightProperty, FontWeights.Bold);
            ipFactory.SetValue(TextBlock.ForegroundProperty, Brushes.DarkGreen);
            whitelistFactory.AppendChild(ipFactory);

            var descFactory = new FrameworkElementFactory(typeof(TextBlock));
            descFactory.SetBinding(TextBlock.TextProperty, new Binding("Description"));
            descFactory.SetValue(TextBlock.FontSizeProperty, 11.0);
            descFactory.SetValue(TextBlock.ForegroundProperty, Brushes.Gray);
            whitelistFactory.AppendChild(descFactory);

            whitelistTemplate.VisualTree = whitelistFactory;
            _whitelistBox.ItemTemplate = whitelistTemplate;

            whitelistPanel.Children.Add(_whitelistBox);

            var whitelistButtonPanel = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 10, 0, 0) };

            _newIPTextBox = new TextBox
            {
                Width = 150,
                Margin = new Thickness(0, 0, 10, 0),
                ToolTip = "Введите IP адрес (например: 192.168.1.100)"
            };

            // Добавляем placeholder текст
            _newIPTextBox.GotFocus += (s, e) =>
            {
                if (_newIPTextBox.Text == "192.168.1.100")
                {
                    _newIPTextBox.Text = "";
                    _newIPTextBox.Foreground = Brushes.Black;
                }
            };
            _newIPTextBox.LostFocus += (s, e) =>
            {
                if (string.IsNullOrWhiteSpace(_newIPTextBox.Text))
                {
                    _newIPTextBox.Text = "192.168.1.100";
                    _newIPTextBox.Foreground = Brushes.Gray;
                }
            };
            _newIPTextBox.Text = "192.168.1.100";
            _newIPTextBox.Foreground = Brushes.Gray;

            whitelistButtonPanel.Children.Add(_newIPTextBox);

            var addButton = new Button
            {
                Content = "➕ Добавить в белый список",
                Padding = new Thickness(10, 5, 10, 5),
                Background = Brushes.LightGreen,
                Foreground = Brushes.DarkGreen
            };
            addButton.Click += AddToWhitelist_Click;
            whitelistButtonPanel.Children.Add(addButton);

            var removeWhiteButton = new Button
            {
                Content = "Удалить",
                Padding = new Thickness(10, 5, 10, 5),
                Margin = new Thickness(10, 0, 0, 0)
            };
            removeWhiteButton.Click += RemoveFromWhitelist_Click;
            whitelistButtonPanel.Children.Add(removeWhiteButton);

            whitelistPanel.Children.Add(whitelistButtonPanel);
            Grid.SetColumn(whitelistPanel, 0);
            grid.Children.Add(whitelistPanel);

            // Черный список
            var blacklistPanel = new StackPanel { Margin = new Thickness(10, 0, 0, 0) };
            blacklistPanel.Children.Add(new TextBlock
            {
                Text = "Черный список",
                FontSize = 16,
                FontWeight = FontWeights.Bold,
                Margin = new Thickness(0, 0, 0, 10)
            });

            _blacklistBox = new ListBox { Height = 300 };
            _blacklistBox.ItemsSource = BlacklistedIPs;
            _blacklistBox.DisplayMemberPath = "IPAddress";
            blacklistPanel.Children.Add(_blacklistBox);

            var unblockButton = new Button
            {
                Content = "Разблокировать",
                Padding = new Thickness(10, 5, 10, 5),
                Margin = new Thickness(0, 10, 0, 0)
            };
            unblockButton.Click += UnblockIP_Click;
            blacklistPanel.Children.Add(unblockButton);

            var unblockAllButton = new Button
            {
                Content = "Разблокировать все",
                Padding = new Thickness(10, 5, 10, 5),
                Margin = new Thickness(0, 5, 0, 0),
                Background = Brushes.DarkOrange,
                Foreground = Brushes.White
            };
            unblockAllButton.Click += UnblockAllIPs_Click;
            blacklistPanel.Children.Add(unblockAllButton);

            var testFirewallButton = new Button
            {
                Content = "🧪 Тест создания правила Firewall",
                Padding = new Thickness(10, 5, 10, 5),
                Margin = new Thickness(0, 5, 0, 0),
                Background = Brushes.Purple,
                Foreground = Brushes.White
            };
            testFirewallButton.Click += TestFirewallRule_Click;
            blacklistPanel.Children.Add(testFirewallButton);

            Grid.SetColumn(blacklistPanel, 1);
            grid.Children.Add(blacklistPanel);

            return grid;
        }

        private UIElement CreateSettingsContent()
        {
            var panel = new StackPanel { Margin = new Thickness(20) };

            panel.Children.Add(new TextBlock
            {
                Text = "Настройки системы",
                FontSize = 18,
                FontWeight = FontWeights.Bold,
                Margin = new Thickness(0, 0, 0, 20)
            });



            _autoBlockEnabledCheck = new CheckBox
            {
                Content = "Автоматическая блокировка",
                IsChecked = _config.AutoBlockEnabled,
                Margin = new Thickness(0, 0, 0, 10)
            };
            _autoBlockEnabledCheck.Checked += (s, e) => _config.AutoBlockEnabled = true;
            _autoBlockEnabledCheck.Unchecked += (s, e) => _config.AutoBlockEnabled = false;
            panel.Children.Add(_autoBlockEnabledCheck);

            _soundNotificationsCheck = new CheckBox
            {
                Content = "Звуковые уведомления",
                IsChecked = _config.SoundNotifications,
                Margin = new Thickness(0, 0, 0, 20)
            };
            _soundNotificationsCheck.Checked += (s, e) => _config.SoundNotifications = true;
            _soundNotificationsCheck.Unchecked += (s, e) => _config.SoundNotifications = false;
            panel.Children.Add(_soundNotificationsCheck);

            // Пороговые значения
            var thresholdPanel = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 10) };
            thresholdPanel.Children.Add(new TextBlock
            {
                Text = "Пороговое количество подключений:",
                VerticalAlignment = VerticalAlignment.Center,
                Width = 250
            });
            _scanThresholdTextBox = new TextBox
            {
                Text = _config.ScanThreshold.ToString(),
                Width = 100
            };
            _scanThresholdTextBox.TextChanged += (s, e) =>
            {
                if (int.TryParse(_scanThresholdTextBox.Text, out int value))
                    _config.ScanThreshold = value;
            };
            thresholdPanel.Children.Add(_scanThresholdTextBox);
            panel.Children.Add(thresholdPanel);

            var timeWindowPanel = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 20) };
            timeWindowPanel.Children.Add(new TextBlock
            {
                Text = "Временное окно (секунды):",
                VerticalAlignment = VerticalAlignment.Center,
                Width = 250
            });
            _timeWindowTextBox = new TextBox
            {
                Text = _config.TimeWindowSeconds.ToString(),
                Width = 100
            };
            _timeWindowTextBox.TextChanged += (s, e) =>
            {
                if (int.TryParse(_timeWindowTextBox.Text, out int value))
                    _config.TimeWindowSeconds = value;
            };
            timeWindowPanel.Children.Add(_timeWindowTextBox);
            panel.Children.Add(timeWindowPanel);

            // Добавляем длительность блокировки
            var blockDurationPanel = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 20) };
            blockDurationPanel.Children.Add(new TextBlock
            {
                Text = "Длительность блокировки (часы):",
                VerticalAlignment = VerticalAlignment.Center,
                Width = 250
            });
            _blockDurationTextBox = new TextBox
            {
                Text = _config.BlockDurationHours.ToString(),
                Width = 100
            };
            _blockDurationTextBox.TextChanged += (s, e) =>
            {
                if (int.TryParse(_blockDurationTextBox.Text, out int value))
                    _config.BlockDurationHours = value;
            };
            blockDurationPanel.Children.Add(_blockDurationTextBox);
            panel.Children.Add(blockDurationPanel);

            // Секция выбора сетевых интерфейсов
            panel.Children.Add(CreateNetworkInterfaceSection());

            return panel;
        }

        /// <summary>
        /// Создание секции выбора сетевых интерфейсов
        /// </summary>
        private UIElement CreateNetworkInterfaceSection()
        {
            var section = new GroupBox
            {
                Header = "Сетевые интерфейсы для мониторинга",
                Margin = new Thickness(0, 20, 0, 20),
                Padding = new Thickness(10)
            };

            var panel = new StackPanel();

            // Описание
            var descriptionText = new TextBlock
            {
                Text = "Выберите сетевые интерфейсы для мониторинга трафика. Если не выбран ни один интерфейс, мониторинг будет недоступен.",
                Foreground = Brushes.Gray,
                FontSize = 11,
                Margin = new Thickness(0, 0, 0, 15),
                TextWrapping = TextWrapping.Wrap
            };
            panel.Children.Add(descriptionText);

            // Кнопки управления
            var buttonPanel = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 0, 0, 10) };

            _refreshInterfacesButton = new Button
            {
                Content = "🔄 Обновить список",
                Padding = new Thickness(10, 5, 10, 5),
                Margin = new Thickness(0, 0, 10, 0)
            };
            _refreshInterfacesButton.Click += RefreshInterfaces_Click;
            buttonPanel.Children.Add(_refreshInterfacesButton);

            _applyInterfaceSettingsButton = new Button
            {
                Content = "Применить настройки",
                Padding = new Thickness(10, 5, 10, 5),
                IsEnabled = true
            };
            _applyInterfaceSettingsButton.Click += ApplyInterfaceSettings_Click;
            buttonPanel.Children.Add(_applyInterfaceSettingsButton);

            panel.Children.Add(buttonPanel);

            // Список интерфейсов
            _interfaceListPanel = new StackPanel();

            _interfaceListScrollViewer = new ScrollViewer
            {
                Content = _interfaceListPanel,
                MaxHeight = 300,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                BorderBrush = Brushes.LightGray,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(5),
                IsEnabled = true
            };
            panel.Children.Add(_interfaceListScrollViewer);

            section.Content = panel;

            // Загружаем список интерфейсов
            LoadNetworkInterfaces();

            return section;
        }

        private void InitializeEventHandlers()
        {
            // Подписываемся на события сервисов
            _networkMonitoringService.PacketCaptured += OnPacketCaptured;
            _networkMonitoringService.MonitoringStatusChanged += OnMonitoringStatusChanged;
            _portScanDetectionService.PortScanDetected += OnPortScanDetected;
            _ipManagementService.WhitelistChanged += OnWhitelistChanged;
            _ipManagementService.BlacklistChanged += OnBlacklistChanged;
        }

        private void LoadInitialData()
        {
            // Загружаем списки IP
            RefreshIPLists();

            // Загружаем последние события
            RefreshEvents();

            // Загружаем открытые соединения
            RefreshActiveConnections();

            // Инициализируем фильтрованные события
            ApplyEventFilter();
        }

        private void StartPeriodicUpdates()
        {
            // Таймер для обновления активных соединений каждые 50мс (быстрое обновление)
            var connectionsTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromMilliseconds(50)
            };
            connectionsTimer.Tick += (s, e) =>
            {
                RefreshActiveConnections();
            };
            connectionsTimer.Start();

            // Таймер для обновления событий и статуса каждые 0.1 секунды
            var generalTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromSeconds(0.1)
            };
            generalTimer.Tick += (s, e) =>
            {
                RefreshEvents();
                UpdateStatusBar();
            };
            generalTimer.Start();
        }

        private async void StartStopButton_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (IsMonitoring)
                {
                    await _networkMonitoringService.StopMonitoringAsync();
                }
                else
                {
                    // Проверяем права администратора при запуске мониторинга
                    await CheckAdministratorRightsAsync();

                    _ = Task.Run(async () => await _networkMonitoringService.StartMonitoringAsync());
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при переключении мониторинга");
                MessageBox.Show($"Ошибка: {ex.Message}", "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        /// <summary>
        /// Проверяет права администратора и предупреждает пользователя
        /// </summary>
        private async Task CheckAdministratorRightsAsync()
        {
            try
            {
                // Тестируем доступность команд firewall
                var testResult = await Task.Run(() =>
                {
                    try
                    {
                        var startInfo = new System.Diagnostics.ProcessStartInfo
                        {
                            FileName = "netsh",
                            Arguments = "advfirewall show allprofiles state",
                            UseShellExecute = false,
                            RedirectStandardOutput = true,
                            CreateNoWindow = true
                        };

                        using var process = System.Diagnostics.Process.Start(startInfo);
                        if (process == null) return false;

                        process.WaitForExit();
                        return process.ExitCode == 0;
                    }
                    catch
                    {
                        return false;
                    }
                });

                if (!testResult)
                {
                    var result = MessageBox.Show(
                        "ВНИМАНИЕ: Приложение запущено без прав администратора!\n\n" +
                        "Функции автоматической блокировки через Windows Firewall будут недоступны.\n" +
                        "Обнаруженные IP будут добавляться только в черный список приложения.\n\n" +
                        "Для полной защиты рекомендуется:\n" +
                        "• Закрыть приложение\n" +
                        "• Запустить от имени администратора\n\n" +
                        "Продолжить работу без прав администратора?",
                        "Права администратора",
                        MessageBoxButton.YesNo,
                        MessageBoxImage.Warning);

                    if (result == MessageBoxResult.No)
                    {
                        throw new InvalidOperationException("Пользователь отменил запуск без прав администратора");
                    }

                    _logger.LogWarning("Приложение работает без прав администратора - блокировка Firewall недоступна");
                }
                else
                {
                    _logger.LogInformation("Права администратора подтверждены - блокировка Firewall доступна");
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при проверке прав администратора");
                throw;
            }
        }

        private async void AddToWhitelist_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                var ipText = _newIPTextBox.Text;

                // Проверяем, что это не placeholder текст
                if (string.IsNullOrWhiteSpace(ipText) || ipText == "192.168.1.100")
                {
                    MessageBox.Show("Введите действительный IP-адрес", "Предупреждение", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                if (IPAddress.TryParse(ipText, out IPAddress ipAddress))
                {
                    var success = await _ipManagementService.AddToWhitelistAsync(
                        ipAddress,
                        $"Добавлен вручную {DateTime.Now:dd.MM.yyyy HH:mm}",
                        "Пользователь");

                    if (success)
                    {
                        // Сбрасываем поле к placeholder
                        _newIPTextBox.Text = "192.168.1.100";
                        _newIPTextBox.Foreground = Brushes.Gray;

                        MessageBox.Show($"IP-адрес {ipAddress} добавлен в белый список!\n\n" +
                                      "Этот IP больше НЕ будет проверяться на сканирование портов.",
                                      "Успех", MessageBoxButton.OK, MessageBoxImage.Information);

                        _logger.LogInformation("IP {IPAddress} добавлен в белый список пользователем", ipAddress);
                    }
                    else
                    {
                        MessageBox.Show($"IP-адрес {ipAddress} уже находится в белом списке",
                                      "Предупреждение", MessageBoxButton.OK, MessageBoxImage.Warning);
                    }
                }
                else
                {
                    MessageBox.Show($"Неверный формат IP-адреса: {ipText}\n\n" +
                                  "Примеры правильного формата:\n" +
                                  "• 192.168.1.100\n" +
                                  "• 10.0.0.1\n" +
                                  "• 172.16.0.50",
                                  "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при добавлении IP в белый список");
                MessageBox.Show($"Ошибка при добавлении IP в белый список:\n{ex.Message}",
                              "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private async void RemoveFromWhitelist_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (_whitelistBox.SelectedItem is WhitelistedIP selectedIP)
                {
                    var result = MessageBox.Show($"Удалить IP {selectedIP.IPAddress} из белого списка?",
                                               "Подтверждение", MessageBoxButton.YesNo, MessageBoxImage.Question);
                    if (result == MessageBoxResult.Yes)
                    {
                        await _ipManagementService.RemoveFromWhitelistAsync(selectedIP.IPAddress);
                        MessageBox.Show("IP-адрес удален из белого списка", "Успех", MessageBoxButton.OK, MessageBoxImage.Information);
                    }
                }
                else
                {
                    MessageBox.Show("Выберите IP-адрес для удаления", "Предупреждение", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при удалении IP из белого списка");
                MessageBox.Show($"Ошибка: {ex.Message}", "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        private async void UnblockIP_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                if (_blacklistBox.SelectedItem is BlacklistedIP selectedIP)
                {
                    var result = MessageBox.Show($"Разблокировать IP {selectedIP.IPAddress}?",
                                               "Подтверждение", MessageBoxButton.YesNo, MessageBoxImage.Question);
                    if (result == MessageBoxResult.Yes)
                    {
                        var success = await _ipManagementService.UnblockIPAsync(selectedIP.IPAddress);
                        if (success)
                        {
                            // Принудительно обновляем списки IP
                            RefreshIPLists();
                            MessageBox.Show("IP-адрес разблокирован", "Успех", MessageBoxButton.OK, MessageBoxImage.Information);
                        }
                        else
                        {
                            MessageBox.Show("Не удалось разблокировать IP-адрес", "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
                        }
                    }
                }
                else
                {
                    MessageBox.Show("Выберите IP-адрес для разблокировки", "Предупреждение", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при разблокировке IP");
                MessageBox.Show($"Ошибка: {ex.Message}", "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }





        /// <summary>
        /// Обновление списка сетевых интерфейсов
        /// </summary>
        private void RefreshInterfaces_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                LoadNetworkInterfaces();
                MessageBox.Show("Список интерфейсов обновлен", "Информация", MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при обновлении списка интерфейсов");
                MessageBox.Show($"Ошибка: {ex.Message}", "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        /// <summary>
        /// Применение настроек интерфейсов
        /// </summary>
        private async void ApplyInterfaceSettings_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                var selectedInterfaces = GetSelectedInterfaces();
                _networkMonitoringService.SetSelectedNetworkInterfaces(selectedInterfaces);

                await _networkMonitoringService.ApplyInterfaceSettingsAsync();

                // Обновляем состояние кнопки запуска
                UpdateStartButtonState();

                if (selectedInterfaces.Count == 0)
                {
                    MessageBox.Show("Настройки применены!\nВыбрано интерфейсов: 0\nМониторинг остановлен.",
                                  "Информация", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                else
                {
                    MessageBox.Show($"Настройки применены!\nВыбрано интерфейсов: {selectedInterfaces.Count}",
                                  "Успех", MessageBoxButton.OK, MessageBoxImage.Information);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при применении настроек интерфейсов");
                MessageBox.Show($"Ошибка: {ex.Message}", "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        /// <summary>
        /// Загрузка списка сетевых интерфейсов
        /// </summary>
        private void LoadNetworkInterfaces()
        {
            try
            {
                _interfaceListPanel.Children.Clear();

                var interfaces = _networkMonitoringService.GetDetailedNetworkInterfaces();
                _logger.LogInformation($"Загружено {interfaces.Count} сетевых интерфейсов");

                if (interfaces.Count == 0)
                {
                    var noInterfacesText = new TextBlock
                    {
                        Text = "Сетевые интерфейсы не найдены",
                        Foreground = Brushes.Red,
                        FontStyle = FontStyles.Italic,
                        Margin = new Thickness(5)
                    };
                    _interfaceListPanel.Children.Add(noInterfacesText);
                    return;
                }

                foreach (var interfaceInfo in interfaces)
                {
                    var interfacePanel = CreateInterfacePanel(interfaceInfo);
                    _interfaceListPanel.Children.Add(interfacePanel);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при загрузке списка интерфейсов");

                var errorText = new TextBlock
                {
                    Text = $"Ошибка загрузки: {ex.Message}",
                    Foreground = Brushes.Red,
                    Margin = new Thickness(5)
                };
                _interfaceListPanel.Children.Add(errorText);
            }
        }

        /// <summary>
        /// Создание панели для отображения информации об интерфейсе
        /// </summary>
        private UIElement CreateInterfacePanel(NetworkInterfaceInfo interfaceInfo)
        {
            var border = new Border
            {
                BorderBrush = Brushes.LightGray,
                BorderThickness = new Thickness(1),
                Margin = new Thickness(0, 2, 0, 2),
                Padding = new Thickness(8),
                Background = interfaceInfo.IsActive ? Brushes.White : Brushes.LightGray
            };

            var panel = new StackPanel();

            // Основная строка с чекбоксом
            var mainPanel = new StackPanel { Orientation = Orientation.Horizontal };

            var checkbox = new CheckBox
            {
                IsChecked = interfaceInfo.IsSelected,
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 0, 10, 0),
                Tag = interfaceInfo.Description // Сохраняем описание для идентификации
            };
            mainPanel.Children.Add(checkbox);

            var infoPanel = new StackPanel();

            // Название интерфейса
            var nameText = new TextBlock
            {
                Text = interfaceInfo.Description,
                FontWeight = FontWeights.Bold,
                TextWrapping = TextWrapping.Wrap
            };
            infoPanel.Children.Add(nameText);

            // Детальная информация
            var detailsPanel = new StackPanel { Orientation = Orientation.Horizontal, Margin = new Thickness(0, 2, 0, 0) };

            // Тип интерфейса
            var typeLabel = new Border
            {
                Background = GetInterfaceTypeColor(interfaceInfo.InterfaceType),
                CornerRadius = new CornerRadius(3),
                Padding = new Thickness(4, 1, 4, 1),
                Margin = new Thickness(0, 0, 5, 0)
            };
            typeLabel.Child = new TextBlock
            {
                Text = interfaceInfo.InterfaceType,
                Foreground = Brushes.White,
                FontSize = 10,
                FontWeight = FontWeights.Bold
            };
            detailsPanel.Children.Add(typeLabel);

            // IP-адрес
            var ipText = new TextBlock
            {
                Text = $"IP: {interfaceInfo.IPAddress}",
                FontSize = 11,
                Foreground = Brushes.DarkBlue,
                Margin = new Thickness(0, 0, 10, 0)
            };
            detailsPanel.Children.Add(ipText);

            // Статус
            var statusText = new TextBlock
            {
                Text = interfaceInfo.IsActive ? "Активен" : "Неактивен",
                FontSize = 11,
                Foreground = interfaceInfo.IsActive ? Brushes.Green : Brushes.Red,
                FontWeight = FontWeights.Bold
            };
            detailsPanel.Children.Add(statusText);

            infoPanel.Children.Add(detailsPanel);
            mainPanel.Children.Add(infoPanel);
            panel.Children.Add(mainPanel);

            border.Child = panel;
            return border;
        }

        /// <summary>
        /// Получение цвета для типа интерфейса
        /// </summary>
        private Brush GetInterfaceTypeColor(string interfaceType)
        {
            return interfaceType switch
            {
                "Ethernet" => Brushes.DarkGreen,
                "Wi-Fi" => Brushes.DarkBlue,
                "VPN" => Brushes.Purple,
                "Виртуальный" => Brushes.Orange,
                "Loopback" => Brushes.Gray,
                "Туннель" => Brushes.DarkCyan,
                "WAN" => Brushes.Brown,
                _ => Brushes.DarkGray
            };
        }

        /// <summary>
        /// Получение списка выбранных интерфейсов
        /// </summary>
        private List<string> GetSelectedInterfaces()
        {
            var selectedInterfaces = new List<string>();

            foreach (Border border in _interfaceListPanel.Children.OfType<Border>())
            {
                var panel = border.Child as StackPanel;
                var mainPanel = panel?.Children[0] as StackPanel;
                var checkbox = mainPanel?.Children[0] as CheckBox;

                if (checkbox?.IsChecked == true && checkbox.Tag is string description)
                {
                    selectedInterfaces.Add(description);
                }
            }

            return selectedInterfaces;
        }

        // Обработчики событий сервисов
        private void OnPacketCaptured(object sender, NetworkEvent networkEvent)
        {
            Dispatcher.BeginInvoke(() =>
            {
                RecentEvents.Insert(0, networkEvent);
                // Увеличиваем лимит до 1000 событий для лучшего анализа
                if (RecentEvents.Count > 1000)
                {
                    RecentEvents.RemoveAt(RecentEvents.Count - 1);
                }

                // Применяем фильтр к новому событию
                ApplyEventFilter();
            });
        }

        private void OnMonitoringStatusChanged(object sender, string status)
        {
            Dispatcher.BeginInvoke(() =>
            {
                IsMonitoring = _networkMonitoringService.IsMonitoring;
                UpdateStartButtonState();
                UpdateStatusBar();
            });
        }

        private void OnPortScanDetected(object sender, PortScanDetectedEventArgs e)
        {
            Dispatcher.BeginInvoke(() =>
            {
                if (_config.SoundNotifications)
                {
                    SystemSounds.Exclamation.Play();
                }

                MessageBox.Show($"Обнаружено сканирование портов от {e.SourceIP}!\n" +
                              $"Количество портов: {e.AnalysisResult.PortCount}\n" +
                              $"Временное окно: {e.AnalysisResult.TimeWindow}с",
                              "Предупреждение безопасности",
                              MessageBoxButton.OK,
                              MessageBoxImage.Warning);
            });
        }

        private void OnWhitelistChanged(object sender, IPListChangedEventArgs e)
        {
            Dispatcher.BeginInvoke(() => RefreshIPLists());
        }

        private void OnBlacklistChanged(object sender, IPListChangedEventArgs e)
        {
            Dispatcher.BeginInvoke(() => RefreshIPLists());
        }

        // Методы обновления данных
        private void RefreshIPLists()
        {
            WhitelistedIPs.Clear();
            foreach (var ip in _ipManagementService.GetWhitelist())
            {
                WhitelistedIPs.Add(ip);
            }

            BlacklistedIPs.Clear();
            foreach (var ip in _ipManagementService.GetBlacklist())
            {
                BlacklistedIPs.Add(ip);
            }
        }

        private void RefreshEvents()
        {
            var events = _portScanDetectionService.GetRecentEvents(500);

            // Обновляем только если есть новые события
            if (events.Count > 0 && (RecentEvents.Count == 0 || events[0].Timestamp > RecentEvents[0].Timestamp))
            {
                RecentEvents.Clear();
                foreach (var evt in events)
                {
                    RecentEvents.Add(evt);
                }

                // Применяем фильтр после обновления событий
                ApplyEventFilter();
            }
        }

        /// <summary>
        /// Обработчик изменения фильтра IP адресов
        /// </summary>
        private void OnIpFilterChanged(object sender, TextChangedEventArgs e)
        {
            if (sender is TextBox textBox)
            {
                _ipFilter = textBox.Text?.Trim() ?? string.Empty;
                ApplyEventFilter();
            }
        }

        /// <summary>
        /// Применение фильтра к событиям
        /// </summary>
        private void ApplyEventFilter()
        {
            try
            {
                FilteredEvents.Clear();

                var filteredEvents = RecentEvents.AsEnumerable();

                // Фильтрация по IP адресу
                if (!string.IsNullOrEmpty(_ipFilter))
                {
                    filteredEvents = filteredEvents.Where(evt =>
                        evt.SourceIP.ToString().Contains(_ipFilter, StringComparison.OrdinalIgnoreCase) ||
                        evt.DestinationIP.ToString().Contains(_ipFilter, StringComparison.OrdinalIgnoreCase));
                }

                foreach (var evt in filteredEvents)
                {
                    FilteredEvents.Add(evt);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при применении фильтра событий");
            }
        }

        private void RefreshActiveConnections()
        {
            try
            {
                var connectionStats = _connectionTrackingService.GetStatistics();
                var allConnections = _connectionTrackingService.GetAllConnections();

                // Фильтруем только открытые TCP соединения (исключаем UDP, Closing и Closed)
                var activeConnections = allConnections.Where(c =>
                    c.Protocol.StartsWith("TCP") && // Только TCP соединения
                    (c.State == ConnectionState.New || c.State == ConnectionState.Established) && // Только активные состояния
                    c.LastSeen > DateTime.Now.AddSeconds(-20) // Только недавние (не старше 20 секунд)
                ).OrderByDescending(c => c.LastSeen).ToList(); // Сортируем по времени последней активности

                ActiveConnections.Clear();
                foreach (var connection in activeConnections)
                {
                    ActiveConnections.Add(connection);
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка при обновлении списка открытых соединений");
            }
        }



        /// <summary>
        /// Обновление состояния кнопки запуска мониторинга
        /// </summary>
        private void UpdateStartButtonState()
        {
            if (_startStopButton != null)
            {
                // Кнопка неактивна только если не выбран ни один интерфейс
                if (GetSelectedInterfaces().Count == 0)
                {
                    _startStopButton.IsEnabled = false;
                    _startStopButton.ToolTip = "Выберите хотя бы один интерфейс для мониторинга";
                }
                else
                {
                    _startStopButton.IsEnabled = true;
                    _startStopButton.ToolTip = IsMonitoring ? "Остановить мониторинг" : "Запустить мониторинг";
                }

                // Обновляем текст кнопки
                _startStopButton.Content = StartButtonText;
            }
        }

        private void UpdateStatusBar()
        {
            if (_statusText != null)
            {
                _statusText.Text = $"Статус: {MonitoringStatusText} | " +
                                 $"Открытых соединений: {ActiveConnections.Count} | " +
                                 $"{DateTime.Now:HH:mm:ss}";
            }
        }

        protected virtual void OnPropertyChanged(string propertyName)
        {
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName));
        }

        /// <summary>
        /// Создание содержимого вкладки тестирования
        /// </summary>
        private Grid CreateTestingContent()
        {
            var grid = new Grid { Margin = new Thickness(20) };
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // Заголовок
            var titleText = new TextBlock
            {
                Text = "Тестирование системы обнаружения сканирования портов с помощью Nmap",
                FontSize = 18,
                FontWeight = FontWeights.Bold,
                Margin = new Thickness(0, 0, 0, 20),
                HorizontalAlignment = HorizontalAlignment.Center
            };
            Grid.SetRow(titleText, 0);
            grid.Children.Add(titleText);

            // Панель настроек теста
            var settingsPanel = CreateTestSettingsPanel();
            Grid.SetRow(settingsPanel, 1);
            grid.Children.Add(settingsPanel);

            // Панель результатов
            var resultsPanel = CreateTestResultsPanel();
            Grid.SetRow(resultsPanel, 2);
            grid.Children.Add(resultsPanel);

            return grid;
        }

        /// <summary>
        /// Создание панели настроек теста
        /// </summary>
        private Border CreateTestSettingsPanel()
        {
            var border = new Border
            {
                BorderBrush = Brushes.LightGray,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(15),
                Margin = new Thickness(0, 0, 0, 20),
                Background = Brushes.White
            };

            var grid = new Grid();
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            // Левая колонка
            var leftPanel = new StackPanel { Margin = new Thickness(0, 0, 10, 0) };

            // Тип сканирования
            leftPanel.Children.Add(new TextBlock { Text = "Тип сканирования:", FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 5) });
            _scanTypeComboBox = new ComboBox { Margin = new Thickness(0, 0, 0, 15) };

            // Основные TCP сканирования
            _scanTypeComboBox.Items.Add(new ComboBoxItem { Content = "TCP SYN сканирование (-sS)", Tag = NmapScanType.TcpSyn });
            _scanTypeComboBox.Items.Add(new ComboBoxItem { Content = "TCP Connect сканирование (-sT)", Tag = NmapScanType.TcpConnect });
            _scanTypeComboBox.Items.Add(new ComboBoxItem { Content = "TCP FIN сканирование (-sF)", Tag = NmapScanType.TcpFin });
            _scanTypeComboBox.Items.Add(new ComboBoxItem { Content = "TCP NULL сканирование (-sN)", Tag = NmapScanType.TcpNull });
            _scanTypeComboBox.Items.Add(new ComboBoxItem { Content = "TCP Xmas сканирование (-sX)", Tag = NmapScanType.TcpXmas });
            _scanTypeComboBox.Items.Add(new ComboBoxItem { Content = "TCP ACK сканирование (-sA)", Tag = NmapScanType.TcpAck });

            // UDP и комбинированные
            _scanTypeComboBox.Items.Add(new ComboBoxItem { Content = "UDP сканирование (-sU)", Tag = NmapScanType.Udp });
            _scanTypeComboBox.Items.Add(new ComboBoxItem { Content = "Комбинированное TCP+UDP (-sS -sU)", Tag = NmapScanType.Combined });

            // Продвинутые
            _scanTypeComboBox.Items.Add(new ComboBoxItem { Content = "Агрессивное сканирование (-A)", Tag = NmapScanType.Aggressive });

            _scanTypeComboBox.SelectedIndex = 1; // TCP Connect по умолчанию
            leftPanel.Children.Add(_scanTypeComboBox);

            // Целевой IP
            leftPanel.Children.Add(new TextBlock { Text = "Целевой IP адрес:", FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 5) });
            _targetIPTextBox = new TextBox { Text = "127.0.0.1", Margin = new Thickness(0, 0, 0, 15) };
            leftPanel.Children.Add(_targetIPTextBox);

            Grid.SetColumn(leftPanel, 0);
            Grid.SetRow(leftPanel, 0);
            grid.Children.Add(leftPanel);

            // Правая колонка
            var rightPanel = new StackPanel { Margin = new Thickness(10, 0, 0, 0) };

            // Порты
            rightPanel.Children.Add(new TextBlock { Text = "Диапазон портов:", FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 5) });
            _portsTextBox = new TextBox { Text = "1-100", Margin = new Thickness(0, 0, 0, 15) };
            rightPanel.Children.Add(_portsTextBox);

            // Скорость
            rightPanel.Children.Add(new TextBlock { Text = "Скорость сканирования:", FontWeight = FontWeights.Bold, Margin = new Thickness(0, 0, 0, 5) });
            _speedComboBox = new ComboBox { Margin = new Thickness(0, 0, 0, 15) };
            _speedComboBox.Items.Add(new ComboBoxItem { Content = "Медленно (-T1)", Tag = NmapSpeed.Slow });
            _speedComboBox.Items.Add(new ComboBoxItem { Content = "Средне (-T3)", Tag = NmapSpeed.Medium });
            _speedComboBox.Items.Add(new ComboBoxItem { Content = "Быстро (-T4)", Tag = NmapSpeed.Fast });
            _speedComboBox.SelectedIndex = 1; // Средне по умолчанию
            rightPanel.Children.Add(_speedComboBox);

            Grid.SetColumn(rightPanel, 1);
            Grid.SetRow(rightPanel, 0);
            grid.Children.Add(rightPanel);

            border.Child = grid;
            return border;
        }

        /// <summary>
        /// Создание панели результатов теста
        /// </summary>
        private Border CreateTestResultsPanel()
        {
            var border = new Border
            {
                BorderBrush = Brushes.LightGray,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(5),
                Padding = new Thickness(15),
                Background = Brushes.White
            };

            var grid = new Grid();
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });

            // Заголовок результатов
            var resultsTitle = new TextBlock
            {
                Text = "Результаты тестирования",
                FontSize = 16,
                FontWeight = FontWeights.Bold,
                Margin = new Thickness(0, 0, 0, 15)
            };
            Grid.SetRow(resultsTitle, 0);
            grid.Children.Add(resultsTitle);

            // Кнопки управления
            var buttonPanel = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                Margin = new Thickness(0, 0, 0, 15)
            };

            _startTestButton = new Button
            {
                Content = "Запустить nmap в cmd",
                Padding = new Thickness(15, 8, 15, 8),
                Margin = new Thickness(0, 0, 10, 0),
                Background = new SolidColorBrush(Color.FromRgb(76, 175, 80)),
                Foreground = Brushes.White,
                BorderThickness = new Thickness(0),
                FontWeight = FontWeights.Bold
            };
            _startTestButton.Click += StartTestButton_Click;

            _stopTestButton = new Button
            {
                Content = "Очистить результаты",
                Padding = new Thickness(15, 8, 15, 8),
                Background = new SolidColorBrush(Color.FromRgb(158, 158, 158)),
                Foreground = Brushes.White,
                BorderThickness = new Thickness(0),
                FontWeight = FontWeights.Bold
            };
            _stopTestButton.Click += StopTestButton_Click;

            buttonPanel.Children.Add(_startTestButton);
            buttonPanel.Children.Add(_stopTestButton);

            Grid.SetRow(buttonPanel, 1);
            grid.Children.Add(buttonPanel);

            // Статус
            var statusPanel = new StackPanel { Margin = new Thickness(0, 0, 0, 15) };

            _testStatusText = new TextBlock
            {
                Text = "Готов к запуску nmap в отдельном cmd окне",
                FontWeight = FontWeights.Bold,
                Margin = new Thickness(0, 0, 0, 10),
                Foreground = new SolidColorBrush(Color.FromRgb(33, 150, 243))
            };
            statusPanel.Children.Add(_testStatusText);

            // Инструкция
            var instructionText = new TextBlock
            {
                Text = "После запуска nmap переходите на вкладку 'Мониторинг' для наблюдения за обнаруженными событиями",
                TextWrapping = TextWrapping.Wrap,
                FontStyle = FontStyles.Italic,
                Foreground = new SolidColorBrush(Color.FromRgb(100, 100, 100))
            };
            statusPanel.Children.Add(instructionText);

            Grid.SetRow(statusPanel, 2);
            grid.Children.Add(statusPanel);

            // Область вывода результатов
            var outputScrollViewer = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Auto
            };

            _testOutputTextBox = new TextBox
            {
                IsReadOnly = true,
                TextWrapping = TextWrapping.Wrap,
                FontFamily = new FontFamily("Consolas"),
                FontSize = 12,
                Background = Brushes.Black,
                Foreground = Brushes.LightGreen,
                Padding = new Thickness(10),
                Text = "Расширенное тестирование системы обнаружения сканирования портов\n\n" +
                       "Доступные типы сканирования:\n" +
                       "• TCP SYN (-sS) - стелс-сканирование, требует админ права\n" +
                       "• TCP Connect (-sT) - полное соединение, безопасно\n" +
                       "• TCP FIN (-sF) - обходит некоторые файрволы\n" +
                       "• TCP NULL (-sN) - очень скрытное сканирование\n" +
                       "• TCP Xmas (-sX) - FIN+PSH+URG флаги одновременно\n" +
                       "• TCP ACK (-sA) - анализ правил файрвола\n" +
                       "• UDP (-sU) - сканирование UDP портов (медленное)\n" +
                       "• Комбинированное - TCP SYN + UDP одновременно\n" +
                       "• Агрессивное (-A) - определение ОС и версий\n\n" +
                       "Инструкция:\n" +
                       "1. Выберите тип сканирования\n" +
                       "2. Укажите IP адрес (127.0.0.1 для localhost)\n" +
                       "3. Задайте порты (1-100, 80,443,22)\n" +
                       "4. Выберите скорость\n" +
                       "5. Нажмите 'Запустить nmap в cmd'\n\n" +
                       "🖥️ Результаты наблюдайте на вкладке 'Мониторинг'\n\n" +
                       "Готов к тестированию!"
            };

            outputScrollViewer.Content = _testOutputTextBox;
            Grid.SetRow(outputScrollViewer, 3);
            grid.Children.Add(outputScrollViewer);

            border.Child = grid;
            return border;
        }

        /// <summary>
        /// Обработчик нажатия кнопки "Запустить тест"
        /// </summary>
        private async void StartTestButton_Click(object sender, RoutedEventArgs e)
        {
            try
            {
                // Проверяем наличие nmap
                if (!await _nmapTestingService.IsNmapAvailableAsync())
                {
                    MessageBox.Show("Nmap не найден в системе. Пожалуйста, установите Nmap и убедитесь, что он доступен в PATH.",
                                  "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
                    return;
                }

                // Создаем конфигурацию теста
                var config = new NmapTestConfiguration
                {
                    ScanType = (NmapScanType)((ComboBoxItem)_scanTypeComboBox.SelectedItem).Tag,
                    TargetIP = _targetIPTextBox.Text.Trim(),
                    PortRange = _portsTextBox.Text.Trim(),
                    Speed = (NmapSpeed)((ComboBoxItem)_speedComboBox.SelectedItem).Tag
                };

                // Валидация
                if (string.IsNullOrEmpty(config.TargetIP))
                {
                    MessageBox.Show("Укажите целевой IP адрес", "Ошибка", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                if (string.IsNullOrEmpty(config.PortRange))
                {
                    MessageBox.Show("Укажите диапазон портов", "Ошибка", MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }

                // Предупреждения для специальных типов сканирования
                string warningMessage = GetScanTypeWarning(config.ScanType);
                if (!string.IsNullOrEmpty(warningMessage))
                {
                    var result = MessageBox.Show(warningMessage + "\n\nПродолжить?",
                                                "Предупреждение",
                                                MessageBoxButton.YesNo,
                                                MessageBoxImage.Warning);
                    if (result == MessageBoxResult.No)
                        return;
                }

                // Строим команду nmap
                string nmapCommand = $"nmap {config.BuildNmapCommand()}";

                // Запускаем cmd с nmap в отдельном окне
                var startInfo = new ProcessStartInfo
                {
                    FileName = "cmd.exe",
                    Arguments = $"/k \"title Nmap Test - {config.TargetIP} && {nmapCommand}\"",
                    UseShellExecute = true,
                    WindowStyle = ProcessWindowStyle.Normal
                };

                Process.Start(startInfo);

                // Обновляем статус
                _testStatusText.Text = $"Nmap запущен в отдельном окне: {nmapCommand}";
                _testOutputTextBox.Text = $" Команда nmap запущена в отдельном cmd окне:\n\n{nmapCommand}\n\n" +
                                        "Для наблюдения за результатами:\n" +
                                        "1. Переходите на вкладку 'Мониторинг'\n" +
                                        "2. Следите за появлением новых событий\n" +
                                        "3. Проверяйте открытые соединения\n\n" +
                                        "Совет: Оставьте cmd окно открытым для наблюдения за прогрессом сканирования.";

                _logger.LogInformation($"[ТЕСТ] Запущен nmap в отдельном cmd окне: {nmapCommand}");
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ТЕСТ] Ошибка при запуске nmap");
                MessageBox.Show($"Ошибка при запуске nmap: {ex.Message}", "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
            }
        }

        /// <summary>
        /// Обработчик нажатия кнопки "Очистить результаты"
        /// </summary>
        private void StopTestButton_Click(object sender, RoutedEventArgs e)
        {
            // Очищаем область результатов
            _testOutputTextBox.Text = "Область результатов очищена.\n\n" +
                                    "Настройте параметры сканирования и нажмите 'Запустить nmap' для начала тестирования.";
            _testStatusText.Text = "Готов к запуску";

            _logger.LogInformation("[ТЕСТ] Область результатов очищена пользователем");
        }

        /// <summary>
        /// Получить предупреждение для типа сканирования
        /// </summary>
        private string GetScanTypeWarning(NmapScanType scanType)
        {
            return scanType switch
            {
                NmapScanType.TcpSyn =>
                    "TCP SYN сканирование требует права администратора.\n" +
                    "Запустите приложение от имени администратора или выберите TCP Connect.",

                NmapScanType.Udp =>
                    "UDP сканирование очень медленное и может занять много времени.\n" +
                    "Рекомендуется использовать небольшой диапазон портов (например: 53,67,68,123).",

                NmapScanType.Combined =>
                    "Комбинированное сканирование (TCP+UDP) требует прав администратора и займет много времени.\n" +
                    "Рекомендуется использовать небольшой диапазон портов.",

                NmapScanType.Aggressive =>
                    "Агрессивное сканирование включает определение ОС, версий и запуск скриптов.\n" +
                    "Это может занять значительное время и быть заметным для целевой системы.",

                NmapScanType.TcpXmas or NmapScanType.TcpFin or NmapScanType.TcpNull =>
                    "Стелс-сканирования могут не работать корректно на некоторых системах.\n" +
                    "Результаты могут быть неточными для localhost (127.0.0.1).",

                NmapScanType.TcpAck =>
                    "ACK сканирование не определяет открытые порты, а только правила файрвола.\n" +
                    "Используется для анализа фильтрации пакетов.",

                _ => string.Empty
            };
        }
    }

    /// <summary>
    /// Конвертор для отображения индикатора нового соединения
    /// </summary>
    public class BoolToNewConnectionConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is bool isNew)
            {
                return isNew ? "[NEW]" : "";
            }
            return "";
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            throw new NotImplementedException();
        }
    }

    /// <summary>
    /// Конвертор для цвета индикатора нового соединения
    /// </summary>
    public class BoolToColorConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is bool isNew)
            {
                return isNew ? Brushes.Green : Brushes.Gray;
            }
            return Brushes.Gray;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            throw new NotImplementedException();
        }
    }

    /// <summary>
    /// Конвертер для цветового кодирования статусов соединений
    /// </summary>
    public class ConnectionStatusToColorConverter : IValueConverter
    {
        public object Convert(object value, Type targetType, object parameter, CultureInfo culture)
        {
            if (value is string status)
            {
                return status switch
                {
                    "New" => Brushes.Green,
                    "Closed" => Brushes.Red,
                    "Black list" => Brushes.Orange,
                    _ => Brushes.Black
                };
            }
            return Brushes.Black;
        }

        public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture)
        {
            throw new NotImplementedException();
        }
    }

    /// <summary>
    /// Обработчик для очистки всех правил Windows Firewall
    /// </summary>
    public partial class MainWindow
    {
        private async void UnblockAllIPs_Click(object sender, RoutedEventArgs e)
        {
            // Получаем список всех заблокированных IP
            var blockedIPs = BlacklistedIPs.Where(ip => ip.IsActive).ToList();

            if (!blockedIPs.Any())
            {
                MessageBox.Show("Нет активных заблокированных IP адресов для разблокировки.",
                              "Информация", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            var result = MessageBox.Show(
                $"Разблокировать ВСЕ IP адреса из черного списка?\n\n" +
                $"Будет разблокировано: {blockedIPs.Count} IP адресов\n" +
                $"Это действие удалит IP из черного списка и из Windows Firewall.",
                "Подтверждение разблокировки всех IP",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

            if (result == MessageBoxResult.Yes)
            {
                try
                {
                    int successCount = 0;
                    int totalCount = blockedIPs.Count;

                    _logger.LogInformation("Начинаем массовую разблокировку {Count} IP адресов", totalCount);

                    foreach (var blockedIP in blockedIPs)
                    {
                        try
                        {
                            var success = await _ipManagementService.UnblockIPAsync(blockedIP.IPAddress);
                            if (success)
                            {
                                successCount++;
                                _logger.LogDebug("IP {IPAddress} успешно разблокирован", blockedIP.IPAddress);
                            }
                            else
                            {
                                _logger.LogWarning("Не удалось разблокировать IP {IPAddress}", blockedIP.IPAddress);
                            }
                        }
                        catch (Exception ex)
                        {
                            _logger.LogError(ex, "Ошибка при разблокировке IP {IPAddress}", blockedIP.IPAddress);
                        }
                    }

                    if (successCount == totalCount)
                    {
                        MessageBox.Show($"Все IP адреса успешно разблокированы!\n\n" +
                                      $"Разблокировано: {successCount} из {totalCount}",
                                      "Успех", MessageBoxButton.OK, MessageBoxImage.Information);
                        _logger.LogInformation("Массовая разблокировка завершена успешно: {SuccessCount}/{TotalCount}",
                                             successCount, totalCount);
                    }
                    else if (successCount > 0)
                    {
                        MessageBox.Show($"Частично выполнено!\n\n" +
                                      $"Разблокировано: {successCount} из {totalCount}\n" +
                                      $"Не удалось разблокировать: {totalCount - successCount}",
                                      "Частичный успех", MessageBoxButton.OK, MessageBoxImage.Warning);
                        _logger.LogWarning("Массовая разблокировка завершена частично: {SuccessCount}/{TotalCount}",
                                         successCount, totalCount);
                    }
                    else
                    {
                        MessageBox.Show($"Не удалось разблокировать ни одного IP адреса!\n\n" +
                                      $"Проверьте права администратора и подключение к сети.",
                                      "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
                        _logger.LogError("Массовая разблокировка не удалась: 0/{TotalCount}", totalCount);
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Критическая ошибка при массовой разблокировке IP адресов");
                    MessageBox.Show($"Критическая ошибка при разблокировке:\n{ex.Message}",
                                  "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }

        private async void TestFirewallRule_Click(object sender, RoutedEventArgs e)
        {
            var testIP = "192.168.3.35"; // IP для тестирования

            var result = MessageBox.Show(
                $"Запустить тест создания правила Firewall для IP {testIP}?\n\n" +
                "Это создаст тестовые правила блокировки и проверит их создание.\n" +
                "Подробные логи будут записаны в файл логов.",
                "Тест Firewall",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);

            if (result == MessageBoxResult.Yes)
            {
                try
                {
                    var success = await _firewallManager.TestCreateSingleRuleAsync(testIP);

                    if (success)
                    {
                        MessageBox.Show($"ТЕСТ УСПЕШЕН!\n\n" +
                                      $"Правила для IP {testIP} успешно созданы и проверены.\n" +
                                      "Подробности смотрите в логах приложения.",
                                      "Тест завершен", MessageBoxButton.OK, MessageBoxImage.Information);
                    }
                    else
                    {
                        MessageBox.Show($"ТЕСТ НЕ ПРОЙДЕН!\n\n" +
                                      $"Не удалось создать правила для IP {testIP}.\n" +
                                      "Проверьте:\n" +
                                      "• Права администратора\n" +
                                      "• Доступность Windows Firewall\n" +
                                      "• Логи приложения для подробностей",
                                      "Тест не пройден", MessageBoxButton.OK, MessageBoxImage.Warning);
                    }
                }
                catch (Exception ex)
                {
                    MessageBox.Show($"ОШИБКА ТЕСТА!\n\n" +
                                  $"Исключение при тестировании: {ex.Message}\n\n" +
                                  "Проверьте логи для подробностей.",
                                  "Ошибка теста", MessageBoxButton.OK, MessageBoxImage.Error);
                }
            }
        }
    }
}
