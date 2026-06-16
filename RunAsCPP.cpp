#include <windows.h>
#include <userenv.h>
#include <stdio.h>
#include <string>
#include <vector>
#include <memory>
#include <chrono>
#include <thread>
#include <stdexcept>  // ДОБАВЛЕНО!

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "userenv.lib")

// === Утилиты для работы со строками ===
std::string WideToUtf8(const std::wstring& wstr) {
    if (wstr.empty()) return std::string();
    int size = WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, NULL, 0, NULL, NULL);
    std::string result(size - 1, 0);
    WideCharToMultiByte(CP_UTF8, 0, wstr.c_str(), -1, &result[0], size, NULL, NULL);
    return result;
}

std::wstring Utf8ToWide(const std::string& str) {
    if (str.empty()) return std::wstring();
    int size = MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, NULL, 0);
    std::wstring result(size - 1, 0);
    MultiByteToWideChar(CP_UTF8, 0, str.c_str(), -1, &result[0], size);
    return result;
}

// === Функция для включения привилегий ===
bool EnablePrivilege(HANDLE hToken, LPCTSTR lpszPrivilegeName, bool enable) {
    TOKEN_PRIVILEGES tp;
    LUID luid;
    
    if (!LookupPrivilegeValue(NULL, lpszPrivilegeName, &luid)) {
        fprintf(stderr, "ERROR: LookupPrivilegeValue failed: %d\n", GetLastError());
        return false;
    }
    
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = enable ? SE_PRIVILEGE_ENABLED : 0;
    
    if (!AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL)) {
        fprintf(stderr, "ERROR: AdjustTokenPrivileges failed: %d\n", GetLastError());
        return false;
    }
    
    return true;
}

// === Функция для захвата вывода процесса ===
std::string CaptureProcessOutput(HANDLE hProcess, HANDLE hStdoutRead, HANDLE hStderrRead) {
    std::string output;
    char buffer[4096];
    DWORD bytesRead;
    bool stdoutClosed = false, stderrClosed = false;
    
    while (!stdoutClosed || !stderrClosed) {
        if (!stdoutClosed) {
            if (ReadFile(hStdoutRead, buffer, sizeof(buffer) - 1, &bytesRead, NULL)) {
                if (bytesRead > 0) {
                    buffer[bytesRead] = '\0';
                    output += buffer;
                }
            } else {
                stdoutClosed = true;
            }
        }
        
        if (!stderrClosed) {
            if (ReadFile(hStderrRead, buffer, sizeof(buffer) - 1, &bytesRead, NULL)) {
                if (bytesRead > 0) {
                    buffer[bytesRead] = '\0';
                    output += buffer;
                }
            } else {
                stderrClosed = true;
            }
        }
        
        if (WaitForSingleObject(hProcess, 100) == WAIT_OBJECT_0) {
            if (!stdoutClosed) {
                while (ReadFile(hStdoutRead, buffer, sizeof(buffer) - 1, &bytesRead, NULL) && bytesRead > 0) {
                    buffer[bytesRead] = '\0';
                    output += buffer;
                }
            }
            if (!stderrClosed) {
                while (ReadFile(hStderrRead, buffer, sizeof(buffer) - 1, &bytesRead, NULL) && bytesRead > 0) {
                    buffer[bytesRead] = '\0';
                    output += buffer;
                }
            }
            break;
        }
    }
    
    return output;
}

// === Основная функция ===
int RunAsUser(const std::string& username, const std::string& password, 
              const std::string& command, const std::string& domain = "",
              int logonType = 8, DWORD timeoutMs = 30000) {
    
    HANDLE hToken = NULL;
    HANDLE hDuplicatedToken = NULL;
    HANDLE hProcess = NULL;
    HANDLE hStdoutRead = NULL, hStdoutWrite = NULL;
    HANDLE hStderrRead = NULL, hStderrWrite = NULL;
    SECURITY_ATTRIBUTES sa = { sizeof(SECURITY_ATTRIBUTES), NULL, TRUE };
    STARTUPINFOW si = { sizeof(STARTUPINFOW) };
    PROCESS_INFORMATION pi = { 0 };
    DWORD dwCreationFlags = CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT;
    int exitCode = 1;
    
    try {
        std::wstring wUsername = Utf8ToWide(username);
        std::wstring wPassword = Utf8ToWide(password);
        std::wstring wDomain = domain.empty() ? L"." : Utf8ToWide(domain);
        std::wstring wCommand = Utf8ToWide(command);
        
        // 1. Аутентификация
        if (!LogonUserW(wUsername.c_str(), wDomain.c_str(), wPassword.c_str(),
                        LOGON32_LOGON_NETWORK_CLEARTEXT, LOGON32_PROVIDER_DEFAULT, &hToken)) {
            DWORD err = GetLastError();
            fprintf(stderr, "ERROR: LogonUser failed: %d\n", err);
            throw std::runtime_error("LogonUser failed");
        }
        
        // 2. Включаем нужные привилегии в токене
        if (!EnablePrivilege(hToken, SE_INCREASE_QUOTA_NAME, true)) {
            fprintf(stderr, "WARNING: Could not enable SE_INCREASE_QUOTA_NAME\n");
        }
        if (!EnablePrivilege(hToken, SE_ASSIGNPRIMARYTOKEN_NAME, true)) {
            fprintf(stderr, "WARNING: Could not enable SE_ASSIGNPRIMARYTOKEN_NAME\n");
        }
        
        // 3. Дублируем токен
        if (!DuplicateTokenEx(hToken, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_PRIVILEGES,
                              NULL, SecurityIdentification, TokenPrimary, &hDuplicatedToken)) {
            DWORD err = GetLastError();
            fprintf(stderr, "ERROR: DuplicateTokenEx failed: %d\n", err);
            throw std::runtime_error("DuplicateTokenEx failed");
        }
        
        // 4. Создаём каналы
        if (!CreatePipe(&hStdoutRead, &hStdoutWrite, &sa, 0)) {
            throw std::runtime_error("CreatePipe stdout failed");
        }
        if (!CreatePipe(&hStderrRead, &hStderrWrite, &sa, 0)) {
            throw std::runtime_error("CreatePipe stderr failed");
        }
        
        // 5. Настройка STARTUPINFO
        si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE;
        si.hStdOutput = hStdoutWrite;
        si.hStdError = hStderrWrite;
        si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        

        // 6. Запускаем процесс
 if (!CreateProcessWithLogonW(
    wUsername.c_str(),           // Имя пользователя
    wDomain.c_str(),             // Домен
    wPassword.c_str(),           // Пароль
    LOGON_NETCREDENTIALS_ONLY,   // Флаг входа
    NULL,                        // Приложение (используем командную строку)
    (LPWSTR)wCommand.c_str(),    // Командная строка
    dwCreationFlags,             // Флаги создания
    NULL,                        // Переменные окружения
    NULL,                        // Рабочая директория
    &si,                         // STARTUPINFO
    &pi                          // PROCESS_INFORMATION
)) {
    DWORD err = GetLastError();
    fprintf(stderr, "ERROR: CreateProcessWithLogonW failed: %d\n", err);
    throw std::runtime_error("CreateProcessWithLogonW failed");
}

        
        hProcess = pi.hProcess;
        
        CloseHandle(hStdoutWrite);
        CloseHandle(hStderrWrite);
        hStdoutWrite = NULL;
        hStderrWrite = NULL;
        CloseHandle(hToken);
        CloseHandle(hDuplicatedToken);
        hToken = NULL;
        hDuplicatedToken = NULL;
        
        // 7. Захватываем вывод
        std::string output = CaptureProcessOutput(hProcess, hStdoutRead, hStderrRead);
        
        GetExitCodeProcess(hProcess, (LPDWORD)&exitCode);
        
        fprintf(stdout, "%s", output.c_str());
        fflush(stdout);
        
    } catch (const std::exception& e) {
        fprintf(stderr, "ERROR: %s\n", e.what());
        exitCode = 1;
    }
    
    // Очистка
    if (hToken) CloseHandle(hToken);
    if (hDuplicatedToken) CloseHandle(hDuplicatedToken);
    if (hProcess) CloseHandle(hProcess);
    if (pi.hThread) CloseHandle(pi.hThread);
    if (hStdoutRead) CloseHandle(hStdoutRead);
    if (hStderrRead) CloseHandle(hStderrRead);
    if (hStdoutWrite) CloseHandle(hStdoutWrite);
    if (hStderrWrite) CloseHandle(hStderrWrite);
    
    return exitCode;
}

int main(int argc, char* argv[]) {
    if (argc < 4) {
        fprintf(stderr, "Usage: RunAs.exe <username> <password> <command> [domain] [logon_type]\n");
        fprintf(stderr, "  logon_type: 8 - NetworkCleartext (default, bypass UAC)\n");
        fprintf(stderr, "              2 - Interactive\n");
        return 1;
    }
    
    std::string username = argv[1];
    std::string password = argv[2];
    std::string command = argv[3];
    std::string domain = (argc > 4) ? argv[4] : "";
    int logonType = (argc > 5) ? atoi(argv[5]) : 8;
    
    return RunAsUser(username, password, command, domain, logonType);
}
