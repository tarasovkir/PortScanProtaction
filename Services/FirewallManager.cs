using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;

namespace PortScanProtection.Services
{
    /// <summary>
    /// Управление правилами Windows Firewall для блокировки IP адресов
    /// </summary>
    public class FirewallManager
    {
        private readonly ILogger<FirewallManager> _logger;
        private const string RULE_PREFIX = "PortScanBlock";

        public FirewallManager(ILogger<FirewallManager> logger)
        {
            _logger = logger;
        }

        /// <summary>
        /// Блокирует IP адрес через Windows Firewall (входящий и исходящий трафик)
        /// </summary>
        /// <param name="ipAddress">IP адрес для блокировки</param>
        /// <returns>True если блокировка успешна</returns>
        public async Task<bool> BlockIPAsync(string ipAddress)
        {
            try
            {
                _logger.LogInformation("Начало блокировки IP {IPAddress} в Windows Firewall", ipAddress);

                var ruleName = $"{RULE_PREFIX}_{ipAddress}";

                // Проверяем доступность netsh команд
                var testResult = await ExecuteFirewallQueryAsync("advfirewall show allprofiles state");
                if (string.IsNullOrEmpty(testResult))
                {
                    _logger.LogError("Не удается выполнить команды netsh - возможно отсутствуют права администратора");
                    return false;
                }

                // Блокируем входящий трафик
                _logger.LogDebug("Создание правила входящего трафика для IP {IPAddress}", ipAddress);
                var inboundSuccess = await ExecuteFirewallCommandAsync(
                    $"advfirewall firewall add rule name=\"{ruleName}_IN\" dir=in action=block remoteip={ipAddress}");

                // Блокируем исходящий трафик
                _logger.LogDebug("Создание правила исходящего трафика для IP {IPAddress}", ipAddress);
                var outboundSuccess = await ExecuteFirewallCommandAsync(
                    $"advfirewall firewall add rule name=\"{ruleName}_OUT\" dir=out action=block remoteip={ipAddress}");

                if (inboundSuccess && outboundSuccess)
                {
                    _logger.LogInformation("IP {IPAddress} успешно заблокирован в Windows Firewall", ipAddress);

                    // Проверяем, действительно ли правила созданы
                    var verificationInbound = await ExecuteFirewallQueryAsync($"advfirewall firewall show rule name=\"{ruleName}_IN\"");
                    var verificationOutbound = await ExecuteFirewallQueryAsync($"advfirewall firewall show rule name=\"{ruleName}_OUT\"");

                    var inboundExists = !string.IsNullOrEmpty(verificationInbound) &&
                                      !verificationInbound.Contains("No rules match") &&
                                      !verificationInbound.Contains("Ни одно правило не соответствует");

                    var outboundExists = !string.IsNullOrEmpty(verificationOutbound) &&
                                       !verificationOutbound.Contains("No rules match") &&
                                       !verificationOutbound.Contains("Ни одно правило не соответствует");

                    if (inboundExists && outboundExists)
                    {
                        _logger.LogInformation("ПРОВЕРКА: Оба правила для IP {IPAddress} успешно найдены в firewall", ipAddress);
                        return true;
                    }
                    else
                    {
                        _logger.LogError("ПРОВЕРКА: Не все правила для IP {IPAddress} найдены. Входящее: {Inbound}, Исходящее: {Outbound}",
                                       ipAddress, inboundExists, outboundExists);
                        return false;
                    }
                }
                else
                {
                    _logger.LogError("Ошибка блокировки IP {IPAddress}. Входящий: {InboundSuccess}, Исходящий: {OutboundSuccess}",
                                   ipAddress, inboundSuccess, outboundSuccess);

                    // Если одно из правил не создалось, удаляем созданные
                    await UnblockIPAsync(ipAddress);
                    return false;
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Исключение при блокировке IP {IPAddress}", ipAddress);
                return false;
            }
        }

        /// <summary>
        /// Разблокирует IP адрес (удаляет правила firewall)
        /// </summary>
        /// <param name="ipAddress">IP адрес для разблокировки</param>
        /// <returns>True если разблокировка успешна</returns>
        public async Task<bool> UnblockIPAsync(string ipAddress)
        {
            try
            {
                var ruleName = $"{RULE_PREFIX}_{ipAddress}";
                
                // Удаляем правило для входящего трафика
                var inboundSuccess = await ExecuteFirewallCommandAsync(
                    $"advfirewall firewall delete rule name=\"{ruleName}_IN\"");

                // Удаляем правило для исходящего трафика
                var outboundSuccess = await ExecuteFirewallCommandAsync(
                    $"advfirewall firewall delete rule name=\"{ruleName}_OUT\"");

                if (inboundSuccess || outboundSuccess)
                {
                    _logger.LogInformation("IP {IPAddress} разблокирован", ipAddress);
                }
                else
                {
                    _logger.LogDebug("IP {IPAddress} разблокировка. Входящий: {InboundSuccess}, Исходящий: {OutboundSuccess}",
                                   ipAddress, inboundSuccess, outboundSuccess);
                }
                return inboundSuccess || outboundSuccess; // Успех если хотя бы одно правило удалено
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Исключение при разблокировке IP {IPAddress}", ipAddress);
                return false;
            }
        }

        /// <summary>
        /// Проверяет, заблокирован ли IP адрес
        /// </summary>
        /// <param name="ipAddress">IP адрес для проверки</param>
        /// <returns>True если IP заблокирован</returns>
        public async Task<bool> IsIPBlockedAsync(string ipAddress)
        {
            try
            {
                var ruleName = $"{RULE_PREFIX}_{ipAddress}";
                var result = await ExecuteFirewallQueryAsync($"advfirewall firewall show rule name=\"{ruleName}_IN\"");

                // Проверяем на отсутствие правил (поддержка русской и английской локализации)
                var noRulesFound = string.IsNullOrEmpty(result) ||
                                 result.Contains("No rules match") ||
                                 result.Contains("Ни одно правило не соответствует");

                _logger.LogDebug("Проверка правила {RuleName}_IN: найдено={RuleFound}, результат: {Result}",
                               ruleName, !noRulesFound, result?.Trim());

                return !noRulesFound;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка проверки блокировки IP {IPAddress}", ipAddress);
                return false;
            }
        }

        /// <summary>
        /// Получает список всех заблокированных IP адресов
        /// </summary>
        /// <returns>Список заблокированных IP адресов</returns>
        public async Task<List<string>> GetBlockedIPsAsync()
        {
            try
            {
                var result = await ExecuteFirewallQueryAsync($"advfirewall firewall show rule name=all");
                var blockedIPs = new List<string>();

                if (!string.IsNullOrEmpty(result))
                {
                    var lines = result.Split('\n');
                    foreach (var line in lines)
                    {
                        if (line.Contains($"{RULE_PREFIX}_") && line.Contains("_IN"))
                        {
                            // Извлекаем IP из названия правила
                            var startIndex = line.IndexOf($"{RULE_PREFIX}_") + $"{RULE_PREFIX}_".Length;
                            var endIndex = line.IndexOf("_IN", startIndex);
                            if (startIndex > 0 && endIndex > startIndex)
                            {
                                var ip = line.Substring(startIndex, endIndex - startIndex);
                                if (!blockedIPs.Contains(ip))
                                {
                                    blockedIPs.Add(ip);
                                }
                            }
                        }
                    }
                }

                return blockedIPs;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка получения списка заблокированных IP");
                return new List<string>();
            }
        }

        /// <summary>
        /// Удаляет все правила блокировки созданные приложением
        /// </summary>
        /// <returns>True если очистка успешна</returns>
        public async Task<bool> ClearAllBlockRulesAsync()
        {
            try
            {
                var blockedIPs = await GetBlockedIPsAsync();
                var success = true;

                foreach (var ip in blockedIPs)
                {
                    var result = await UnblockIPAsync(ip);
                    if (!result)
                        success = false;
                }

                _logger.LogInformation("Очищено {RulesCount} правил блокировки", blockedIPs.Count);
                return success;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Ошибка очистки правил блокировки");
                return false;
            }
        }

        /// <summary>
        /// Выполняет команду netsh для управления firewall
        /// </summary>
        private async Task<bool> ExecuteFirewallCommandAsync(string arguments)
        {
            return await Task.Run(() =>
            {
                try
                {
                    _logger.LogDebug("Выполнение команды netsh: {Arguments}", arguments);

                    var startInfo = new ProcessStartInfo
                    {
                        FileName = "netsh",
                        Arguments = arguments,
                        UseShellExecute = true,
                        CreateNoWindow = true,
                        Verb = "runas" // Запуск с правами администратора
                    };

                    _logger.LogDebug("Запуск процесса с правами администратора: {FileName} {Arguments}", startInfo.FileName, startInfo.Arguments);
                    _logger.LogDebug("Параметры процесса: UseShellExecute={UseShellExecute}, Verb={Verb}",
                                   startInfo.UseShellExecute, startInfo.Verb);

                    using var process = Process.Start(startInfo);
                    if (process == null)
                    {
                        _logger.LogError("Не удалось запустить процесс netsh для команды: {Arguments}", arguments);
                        return false;
                    }

                    _logger.LogDebug("Ожидание завершения процесса...");
                    process.WaitForExit();

                    _logger.LogDebug("Процесс завершен. ExitCode: {ExitCode}", process.ExitCode);

                    if (process.ExitCode == 0)
                    {
                        _logger.LogDebug("Firewall команда успешно выполнена: {Arguments}", arguments);
                        return true;
                    }
                    else
                    {
                        _logger.LogWarning("Firewall команда завершилась с ошибкой: {Arguments}. Код: {ExitCode}",
                                         arguments, process.ExitCode);
                        return false;
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Исключение при выполнении firewall команды: {Arguments}", arguments);
                    return false;
                }
            });
        }

        /// <summary>
        /// Выполняет запрос к firewall и возвращает результат
        /// </summary>
        private async Task<string> ExecuteFirewallQueryAsync(string arguments)
        {
            return await Task.Run(() =>
            {
                try
                {
                    _logger.LogDebug("Выполнение запроса netsh: {Arguments}", arguments);

                    var startInfo = new ProcessStartInfo
                    {
                        FileName = "netsh",
                        Arguments = arguments,
                        UseShellExecute = false,
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        CreateNoWindow = true,
                        StandardOutputEncoding = System.Text.Encoding.GetEncoding(866) // CP866 для корректного отображения русского текста
                    };

                    using var process = Process.Start(startInfo);
                    if (process == null)
                    {
                        _logger.LogError("Не удалось запустить процесс netsh для запроса: {Arguments}", arguments);
                        return string.Empty;
                    }

                    process.WaitForExit();
                    var output = process.StandardOutput.ReadToEnd();

                    _logger.LogDebug("Запрос завершен. ExitCode: {ExitCode}", process.ExitCode);
                    _logger.LogDebug("Результат запроса: {Output}", string.IsNullOrEmpty(output) ? "(пусто)" : output.Trim());

                    return output;
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Исключение при выполнении firewall запроса: {Arguments}", arguments);
                    return string.Empty;
                }
            });
        }

        /// <summary>
        /// ТЕСТОВЫЙ МЕТОД: Создание одного правила для отладки
        /// </summary>
        public async Task<bool> TestCreateSingleRuleAsync(string ipAddress)
        {
            try
            {
                _logger.LogInformation("=== НАЧАЛО ТЕСТИРОВАНИЯ СОЗДАНИЯ ПРАВИЛА ===");
                _logger.LogInformation("Тестируем создание правила для IP: {IPAddress}", ipAddress);

                // 1. Проверяем доступность netsh
                _logger.LogInformation("Шаг 1: Проверка доступности netsh команд");
                var testCommand = "advfirewall show allprofiles state";
                var testResult = await ExecuteFirewallQueryAsync(testCommand);
                if (string.IsNullOrEmpty(testResult))
                {
                    _logger.LogError("ОШИБКА: netsh команды недоступны");
                    return false;
                }
                _logger.LogInformation("netsh команды доступны");

                // 2. Проверяем, не существует ли уже правило
                var ruleName = $"{RULE_PREFIX}_{ipAddress}";
                _logger.LogInformation("Шаг 2: Проверка существования правила {RuleName}_IN", ruleName);
                var existingRule = await ExecuteFirewallQueryAsync($"advfirewall firewall show rule name=\"{ruleName}_IN\"");

                var ruleExists = !string.IsNullOrEmpty(existingRule) &&
                               !existingRule.Contains("No rules match") &&
                               !existingRule.Contains("Ни одно правило не соответствует");

                if (ruleExists)
                {
                    _logger.LogWarning("Правило уже существует, удаляем его сначала");
                    await ExecuteFirewallCommandAsync($"advfirewall firewall delete rule name=\"{ruleName}_IN\"");
                    await ExecuteFirewallCommandAsync($"advfirewall firewall delete rule name=\"{ruleName}_OUT\"");
                }
                else
                {
                    _logger.LogInformation("Правило не существует, можно создавать");
                }

                // 3. Создаем правило входящего трафика
                _logger.LogInformation("Шаг 3: Создание правила входящего трафика");
                var inboundCommand = $"advfirewall firewall add rule name=\"{ruleName}_IN\" dir=in action=block remoteip={ipAddress}";
                _logger.LogInformation("Команда: netsh {Command}", inboundCommand);

                var inboundSuccess = await ExecuteFirewallCommandAsync(inboundCommand);
                _logger.LogInformation("Результат создания входящего правила: {Success}", inboundSuccess);

                // 4. Создаем правило исходящего трафика
                _logger.LogInformation("Шаг 4: Создание правила исходящего трафика");
                var outboundCommand = $"advfirewall firewall add rule name=\"{ruleName}_OUT\" dir=out action=block remoteip={ipAddress}";
                _logger.LogInformation("Команда: netsh {Command}", outboundCommand);

                var outboundSuccess = await ExecuteFirewallCommandAsync(outboundCommand);
                _logger.LogInformation("Результат создания исходящего правила: {Success}", outboundSuccess);

                // 5. Проверяем, что правила действительно созданы
                _logger.LogInformation("Шаг 5: Проверка созданных правил");

                var verifyInbound = await ExecuteFirewallQueryAsync($"advfirewall firewall show rule name=\"{ruleName}_IN\"");
                var inboundCreated = !string.IsNullOrEmpty(verifyInbound) &&
                                   !verifyInbound.Contains("No rules match") &&
                                   !verifyInbound.Contains("Ни одно правило не соответствует");

                var verifyOutbound = await ExecuteFirewallQueryAsync($"advfirewall firewall show rule name=\"{ruleName}_OUT\"");
                var outboundCreated = !string.IsNullOrEmpty(verifyOutbound) &&
                                    !verifyOutbound.Contains("No rules match") &&
                                    !verifyOutbound.Contains("Ни одно правило не соответствует");

                _logger.LogInformation("Проверка входящего правила: {Created}", inboundCreated);
                _logger.LogInformation("Проверка исходящего правила: {Created}", outboundCreated);

                if (inboundCreated && outboundCreated)
                {
                    _logger.LogInformation("УСПЕХ: Оба правила успешно созданы!");
                    _logger.LogInformation("=== КОНЕЦ ТЕСТИРОВАНИЯ (УСПЕХ) ===");
                    return true;
                }
                else
                {
                    _logger.LogError("ОШИБКА: Не все правила созданы. Входящее: {Inbound}, Исходящее: {Outbound}",
                                   inboundCreated, outboundCreated);
                    _logger.LogInformation("=== КОНЕЦ ТЕСТИРОВАНИЯ (ОШИБКА) ===");
                    return false;
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "ИСКЛЮЧЕНИЕ при тестировании создания правила");
                _logger.LogInformation("=== КОНЕЦ ТЕСТИРОВАНИЯ (ИСКЛЮЧЕНИЕ) ===");
                return false;
            }
        }
    }
}
