using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using PortScanProtection.Models;

namespace PortScanProtection.Services
{
    /// <summary>
    /// Сервис для тестирования системы с помощью nmap
    /// </summary>
    public class NmapTestingService
    {
        private readonly ILogger<NmapTestingService> _logger;
        private Process _currentProcess;
        private CancellationTokenSource _cancellationTokenSource;

        public event EventHandler<string> OutputReceived;
        public event EventHandler<string> ErrorReceived;
        public event EventHandler<TestResult> TestCompleted;
        public event EventHandler<TestStatus> StatusChanged;

        public NmapTestingService(ILogger<NmapTestingService> logger)
        {
            _logger = logger;
        }

        /// <summary>
        /// Проверка наличия nmap в системе
        /// </summary>
        public async Task<bool> IsNmapAvailableAsync()
        {
            try
            {
                var process = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = "nmap",
                        Arguments = "--version",
                        UseShellExecute = false,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        CreateNoWindow = true
                    }
                };

                process.Start();
                await process.WaitForExitAsync();
                
                return process.ExitCode == 0;
            }
            catch (Exception ex)
            {
                _logger.LogWarning($"[ТЕСТ] Nmap не найден в системе: {ex.Message}");
                return false;
            }
        }

        /// <summary>
        /// Получение пути к nmap
        /// </summary>
        public string GetNmapPath()
        {
            // Проверяем стандартные пути установки nmap
            var possiblePaths = new[]
            {
                "nmap", // В PATH
                @"C:\Program Files (x86)\Nmap\nmap.exe",
                @"C:\Program Files\Nmap\nmap.exe",
                @"C:\Tools\nmap\nmap.exe"
            };

            foreach (var path in possiblePaths)
            {
                try
                {
                    if (path == "nmap" || File.Exists(path))
                    {
                        return path;
                    }
                }
                catch
                {
                    // Игнорируем ошибки доступа к файлам
                }
            }

            return "nmap"; // Возвращаем по умолчанию
        }

        /// <summary>
        /// Запуск теста nmap
        /// </summary>
        public async Task<TestResult> RunTestAsync(NmapTestConfiguration config)
        {
            if (_currentProcess != null && !_currentProcess.HasExited)
            {
                throw new InvalidOperationException("Тест уже выполняется");
            }

            var result = new TestResult
            {
                Configuration = config,
                StartTime = DateTime.Now,
                Status = TestStatus.Running
            };

            _cancellationTokenSource = new CancellationTokenSource();
            StatusChanged?.Invoke(this, TestStatus.Running);

            _logger.LogInformation($"[ТЕСТ] Запуск nmap теста: {config.Description}");
            _logger.LogInformation($"[ТЕСТ] Команда: nmap {config.BuildNmapCommand()}");

            try
            {
                var nmapPath = GetNmapPath();
                var arguments = config.BuildNmapCommand();

                _currentProcess = new Process
                {
                    StartInfo = new ProcessStartInfo
                    {
                        FileName = nmapPath,
                        Arguments = arguments,
                        UseShellExecute = false,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        CreateNoWindow = true,
                        StandardOutputEncoding = Encoding.GetEncoding(866), // CP866 для русской Windows
                        StandardErrorEncoding = Encoding.GetEncoding(866)
                    }
                };

                var outputBuilder = new StringBuilder();
                var errorBuilder = new StringBuilder();

                _currentProcess.OutputDataReceived += (sender, e) =>
                {
                    if (!string.IsNullOrEmpty(e.Data))
                    {
                        outputBuilder.AppendLine(e.Data);
                        OutputReceived?.Invoke(this, e.Data);
                        _logger.LogDebug($"[ТЕСТ] nmap output: {e.Data}");
                    }
                };

                _currentProcess.ErrorDataReceived += (sender, e) =>
                {
                    if (!string.IsNullOrEmpty(e.Data))
                    {
                        errorBuilder.AppendLine(e.Data);
                        ErrorReceived?.Invoke(this, e.Data);
                        _logger.LogWarning($"[ТЕСТ] nmap error: {e.Data}");
                    }
                };

                _currentProcess.Start();
                _currentProcess.BeginOutputReadLine();
                _currentProcess.BeginErrorReadLine();

                // Ждем завершения процесса или отмены
                await WaitForProcessAsync(_currentProcess, _cancellationTokenSource.Token);

                result.EndTime = DateTime.Now;
                result.Output = outputBuilder.ToString();
                result.Errors = errorBuilder.ToString();
                result.ExitCode = _currentProcess.ExitCode;

                if (_cancellationTokenSource.Token.IsCancellationRequested)
                {
                    result.Status = TestStatus.Cancelled;
                    _logger.LogWarning($"[ТЕСТ] Тест отменен пользователем");
                }
                else if (_currentProcess.ExitCode == 0)
                {
                    result.Status = TestStatus.Completed;
                    _logger.LogInformation($"[ТЕСТ] Тест завершен успешно: {result.Summary}");
                }
                else
                {
                    result.Status = TestStatus.Error;
                    _logger.LogError($"[ТЕСТ] Тест завершен с ошибкой. Код: {_currentProcess.ExitCode}");
                }
            }
            catch (Exception ex)
            {
                result.Status = TestStatus.Error;
                result.EndTime = DateTime.Now;
                result.Errors = ex.Message;
                _logger.LogError(ex, $"[ТЕСТ] Ошибка при выполнении nmap теста");
            }
            finally
            {
                StatusChanged?.Invoke(this, result.Status);
                TestCompleted?.Invoke(this, result);
                
                if (_currentProcess != null && !_currentProcess.HasExited)
                {
                    try
                    {
                        _currentProcess.Kill();
                    }
                    catch (Exception ex)
                    {
                        _logger.LogWarning(ex, "[ТЕСТ] Не удалось принудительно завершить процесс nmap");
                    }
                }
                
                _currentProcess?.Dispose();
                _currentProcess = null;
            }

            return result;
        }

        /// <summary>
        /// Остановка текущего теста
        /// </summary>
        public void StopTest()
        {
            try
            {
                _cancellationTokenSource?.Cancel();
                
                if (_currentProcess != null && !_currentProcess.HasExited)
                {
                    _logger.LogInformation("[ТЕСТ] Остановка nmap процесса");
                    _currentProcess.Kill();
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "[ТЕСТ] Ошибка при остановке теста");
            }
        }

        /// <summary>
        /// Проверка, выполняется ли тест в данный момент
        /// </summary>
        public bool IsTestRunning => _currentProcess != null && !_currentProcess.HasExited;

        /// <summary>
        /// Ожидание завершения процесса с поддержкой отмены
        /// </summary>
        private async Task WaitForProcessAsync(Process process, CancellationToken cancellationToken)
        {
            var tcs = new TaskCompletionSource<bool>();
            
            process.EnableRaisingEvents = true;
            process.Exited += (sender, e) => tcs.TrySetResult(true);

            using (cancellationToken.Register(() => tcs.TrySetCanceled()))
            {
                try
                {
                    await tcs.Task;
                }
                catch (OperationCanceledException)
                {
                    if (!process.HasExited)
                    {
                        process.Kill();
                        await Task.Delay(1000); // Даем время на завершение
                    }
                    throw;
                }
            }
        }

        /// <summary>
        /// Освобождение ресурсов
        /// </summary>
        public void Dispose()
        {
            StopTest();
            _cancellationTokenSource?.Dispose();
        }
    }
}
