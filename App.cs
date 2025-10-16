using System;
using System.IO;
using System.Windows;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using PortScanProtection.Models;
using PortScanProtection.Services;
using Serilog;

namespace PortScanProtection
{
    /// <summary>
    /// Главный класс приложения с настройкой DI контейнера
    /// </summary>
    public class App : Application
    {
        private IHost _host;

        protected override async void OnStartup(StartupEventArgs e)
        {
            try
            {
                // Регистрация провайдера кодировок для поддержки CP866 и других кодировок
                System.Text.Encoding.RegisterProvider(System.Text.CodePagesEncodingProvider.Instance);

                // Настройка логирования
                ConfigureLogging();

                // Создание и настройка хоста
                _host = CreateHostBuilder(e.Args).Build();

                // Запуск хоста
                await _host.StartAsync();

                // Создание и отображение главного окна
                var mainWindow = _host.Services.GetRequiredService<MainWindow>();
                mainWindow.Show();

                base.OnStartup(e);
            }
            catch (Exception ex)
            {
                Log.Fatal(ex, "Критическая ошибка при запуске приложения");
                MessageBox.Show($"Критическая ошибка при запуске:\n{ex.Message}", 
                              "Ошибка", MessageBoxButton.OK, MessageBoxImage.Error);
                Shutdown(1);
            }
        }

        protected override async void OnExit(ExitEventArgs e)
        {
            try
            {
                if (_host != null)
                {
                    await _host.StopAsync();
                    _host.Dispose();
                }
            }
            catch (Exception ex)
            {
                Log.Error(ex, "Ошибка при завершении работы приложения");
            }
            finally
            {
                Log.CloseAndFlush();
                base.OnExit(e);
            }
        }

        private static IHostBuilder CreateHostBuilder(string[] args) =>
            Host.CreateDefaultBuilder(args)
                .UseSerilog()
                .ConfigureAppConfiguration((context, config) =>
                {
                    config.SetBasePath(Directory.GetCurrentDirectory());
                    config.AddJsonFile("appsettings.json", optional: true, reloadOnChange: true);
                    config.AddEnvironmentVariables();
                    config.AddCommandLine(args);
                })
                .ConfigureServices((context, services) =>
                {
                    // Регистрация конфигурации
                    var configuration = new SystemConfiguration();
                    context.Configuration.GetSection("SystemConfiguration").Bind(configuration);
                    services.AddSingleton(configuration);

                    // Регистрация сервисов
                    services.AddSingleton<IPManagementService>();
                    services.AddSingleton<FirewallManager>();
                    services.AddSingleton<PortScanDetectionService>();
                    services.AddSingleton<ConnectionTrackingService>();
                    services.AddSingleton<NetworkMonitoringService>();
                    services.AddSingleton<NmapTestingService>();

                    // Регистрация главного окна
                    services.AddTransient<MainWindow>();
                });

        private static void ConfigureLogging()
        {
            var logPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), 
                "PortScanProtection", 
                "Logs", 
                "app-.log");

            // Создаем папку для логов если её нет
            var logDir = Path.GetDirectoryName(logPath);
            if (!Directory.Exists(logDir))
            {
                Directory.CreateDirectory(logDir);
            }

            Log.Logger = new LoggerConfiguration()
                .MinimumLevel.Verbose() // Временно включаем Debug для диагностики
                .MinimumLevel.Override("Microsoft", Serilog.Events.LogEventLevel.Warning)
                .Enrich.FromLogContext()
                .WriteTo.Console()
                .WriteTo.File(logPath, 
                             rollingInterval: RollingInterval.Day,
                             retainedFileCountLimit: 30,
                             outputTemplate: "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level:u3}] {Message:lj}{NewLine}{Exception}")
                .CreateLogger();

            Log.Information("Приложение Port Scan Protection запущено");
        }

        [STAThread]
        public static void Main(string[] args)
        {
            var app = new App();
            app.Run();
        }
    }
}
