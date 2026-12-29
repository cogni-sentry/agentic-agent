// AgenticGuard Windows hook DLL.
//
// Loaded into a target process by guard's injector. It redirects TCP
// connections to the guard proxy (HTTP CONNECT) and leaves everything else
// untouched. The design mirrors ProxyLane's user-mode approach:
//
//   * the hook is installed on a worker thread, never inside the loader lock;
//   * every intercepted call is wrapped in structured exception handling;
//     guard-unreachable traffic falls back to the original destination, while
//     stale fake-DNS destinations fail closed because their real address is gone;
//   * the HTTP CONNECT handshake uses non-blocking polling with a deadline, so
//     both blocking and non-blocking sockets are handled without changing the
//     application's socket mode;
//   * DNS calls are hooked so the tunnel can use the host name (needed for a
//     correct SNI certificate) instead of the resolved address;
//   * getpeername is hooked so the application still observes the original
//     destination, not the guard loopback endpoint;
//   * a named mutex and a readiness event make double injection observable.

#define WIN32_LEAN_AND_MEAN
#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <detours.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

namespace {

constexpr wchar_t kConfigKey[] = L"Software\\AgenticGuard\\Hook";
constexpr int kMaxLogBytes = 4 * 1024 * 1024;
constexpr int kMaxNameCacheEntries = 512;
constexpr size_t kMaxFakeEntries = 4096;
constexpr DWORD kConfigRefreshMs = 5000;
constexpr DWORD kGuardProbeTimeoutMs = 400;
constexpr DWORD kGuardProbeCacheMs = 1500;
constexpr DWORD kTunnelTimeoutMs = 5000;
constexpr size_t kMaxTunnelHeaderBytes = 16 * 1024;

struct Config {
    bool enabled = false;
    bool loaded = false;
    // ProxyLane-style: 443 without a cached name is still tunnelled by IP; the
// gateway picks the MITM certificate from the ClientHello SNI.
bool requireHostnameFor443 = false;
    bool blockQUIC = false;
    // Inject the hook DLL into children at process creation. Chromium sandboxes a
    // child before its first instruction, so post-hoc injection of the network
    // service fails; creation-time injection is the only way in.
    bool injectChildren = true;
    // Defer the BLOCK_NON_MICROSOFT_BINARIES (CIG) policy while a child is created,
    // then re-apply it from inside the child once the hooks are installed.
    bool deferChildCig = true;
    // Echoed back to guard in the identity headers. Sandboxed browser helpers
    // live in another network compartment, so guard cannot see their sockets in
    // the TCP table and relies on the hook reporting the process.
    std::wstring clientToken;
    sockaddr_in guard{};
    std::vector<unsigned short> ports;
    // Loopback HTTP proxy listeners (for example Clash). Connections to these
    // ports are forwarded to Guard without injecting an extra CONNECT, because
    // the client already speaks the local proxy's HTTP proxy protocol.
    std::vector<unsigned short> localProxyPorts;
    std::wstring logPath;
    DWORD loadedAt = 0;
};

SRWLOCK g_lock = SRWLOCK_INIT;
Config g_config;

// The module handle is recorded in DllMain so the fallback configuration and
// the child-injection path can locate the files next to this DLL.
HMODULE g_module = nullptr;
HANDLE g_readyEvent = nullptr;

// Identity of the injected process, reported to guard with every tunnel so the
// per-application policy works for sandboxed helpers too.
std::wstring g_processPath;
std::wstring g_processName;

// Logging uses its own lock: the configuration load and the redirect path both
// log while holding g_lock, and SRW locks are not recursive.
SRWLOCK g_logLock = SRWLOCK_INIT;
std::wstring g_logPath;

// The redirect path must stay cheap: probing guard on every connect and doing a
// reverse lookup for every name-less 443 adds latency under load, so both
// results are cached briefly.
SRWLOCK g_probeLock = SRWLOCK_INIT;
ULONGLONG g_probeAt = 0;
bool g_probeOK = false;
SRWLOCK g_reverseLock = SRWLOCK_INIT;
ULONGLONG g_reverseFailedAt = 0;

// ---------------------------------------------------------------- logging ---

void Log(const char* format, ...) {
    char message[1024];
    va_list arguments;
    va_start(arguments, format);
    _vsnprintf_s(message, sizeof(message), _TRUNCATE, format, arguments);
    va_end(arguments);
    OutputDebugStringA(message);
    OutputDebugStringA("\n");

    std::wstring path;
    AcquireSRWLockShared(&g_logLock);
    path = g_logPath;
    ReleaseSRWLockShared(&g_logLock);
    if (path.empty()) {
        return;
    }
    char narrow[MAX_PATH * 2];
    int written = WideCharToMultiByte(CP_UTF8, 0, path.c_str(), -1, narrow, sizeof(narrow), nullptr, nullptr);
    if (written <= 0) {
        return;
    }
    FILE* file = nullptr;
    if (fopen_s(&file, narrow, "a") != 0 || file == nullptr) {
        return;
    }
    if (ftell(file) > kMaxLogBytes) {
        fclose(file);
        fopen_s(&file, narrow, "w");
        if (file == nullptr) {
            return;
        }
    }
    SYSTEMTIME now;
    GetLocalTime(&now);
    fprintf(file, "%04d-%02d-%02dT%02d:%02d:%02d.%03d pid=%lu %s\n",
            now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond,
            now.wMilliseconds, GetCurrentProcessId(), message);
    fclose(file);
}

// ----------------------------------------------------------------- config ---

std::wstring ReadString(HKEY key, const wchar_t* name) {
    wchar_t buffer[1024];
    DWORD size = sizeof(buffer);
    DWORD type = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(buffer), &size) != ERROR_SUCCESS) {
        return std::wstring();
    }
    if (type != REG_SZ && type != REG_EXPAND_SZ) {
        return std::wstring();
    }
    buffer[(size / sizeof(wchar_t)) < 1024 ? (size / sizeof(wchar_t)) : 1023] = L'\0';
    return std::wstring(buffer);
}

DWORD ReadDword(HKEY key, const wchar_t* name, DWORD fallback) {
    DWORD value = 0;
    DWORD size = sizeof(value);
    DWORD type = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<LPBYTE>(&value), &size) != ERROR_SUCCESS) {
        return fallback;
    }
    return type == REG_DWORD ? value : fallback;
}

bool ParseGuardAddress(const std::wstring& value, sockaddr_in& out) {
    std::string narrow(value.begin(), value.end());
    size_t separator = narrow.rfind(':');
    if (separator == std::string::npos || separator == 0) {
        return false;
    }
    std::string host = narrow.substr(0, separator);
    int port = atoi(narrow.c_str() + separator + 1);
    if (port <= 0 || port > 65535) {
        return false;
    }
    IN_ADDR address;
    if (InetPtonA(AF_INET, host.c_str(), &address) != 1) {
        return false;
    }
    memset(&out, 0, sizeof(out));
    out.sin_family = AF_INET;
    out.sin_addr = address;
    out.sin_port = htons(static_cast<unsigned short>(port));
    return true;
}

std::vector<unsigned short> ParsePorts(const std::wstring& value) {
    std::vector<unsigned short> ports;
    std::string narrow(value.begin(), value.end());
    size_t start = 0;
    while (start < narrow.size()) {
        size_t end = narrow.find_first_of(",; \t\r\n", start);
        if (end == std::string::npos) {
            end = narrow.size();
        }
        int port = atoi(narrow.substr(start, end - start).c_str());
        if (port > 0 && port <= 65535) {
            ports.push_back(static_cast<unsigned short>(port));
        }
        start = end + 1;
    }
    if (ports.empty()) {
        ports.push_back(80);
        ports.push_back(443);
    }
    return ports;
}

std::vector<unsigned short> ParseOptionalPorts(const std::wstring& value) {
    std::vector<unsigned short> ports;
    std::string narrow(value.begin(), value.end());
    size_t start = 0;
    while (start < narrow.size()) {
        size_t end = narrow.find_first_of(",; \t\r\n", start);
        if (end == std::string::npos) {
            end = narrow.size();
        }
        int port = atoi(narrow.substr(start, end - start).c_str());
        if (port > 0 && port <= 65535) {
            ports.push_back(static_cast<unsigned short>(port));
        }
        start = end + 1;
    }
    return ports;
}

// DefaultLogPath points at the hook log that sits next to the DLL directory, so
// a sandboxed child that cannot read HKCU still reports to the usual file.
std::wstring DefaultLogPath() {
    if (g_module == nullptr) {
        return std::wstring();
    }
    wchar_t self[MAX_PATH * 2];
    DWORD length = GetModuleFileNameW(g_module, self, ARRAYSIZE(self));
    if (length == 0 || length >= ARRAYSIZE(self)) {
        return std::wstring();
    }
    std::wstring path(self, length);
    size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return std::wstring();
    }
    return path.substr(0, slash) + L"\\..\\hook.log";
}

// DefaultTokenPath points at the token file that the deployment writes next to
// the hook log. Sandboxed children cannot read HKCU, so this file is the fallback
// source for the identity token.
std::wstring DefaultTokenPath() {
    if (g_module == nullptr) {
        return std::wstring();
    }
    wchar_t self[MAX_PATH * 2];
    DWORD length = GetModuleFileNameW(g_module, self, ARRAYSIZE(self));
    if (length == 0 || length >= ARRAYSIZE(self)) {
        return std::wstring();
    }
    std::wstring path(self, length);
    size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return std::wstring();
    }
    return path.substr(0, slash) + L"\\..\\hook.token";
}

std::wstring InstallationRoot() {
    if (g_module == nullptr) {
        return std::wstring();
    }
    wchar_t self[MAX_PATH * 2];
    DWORD length = GetModuleFileNameW(g_module, self, ARRAYSIZE(self));
    if (length == 0 || length >= ARRAYSIZE(self)) {
        return std::wstring();
    }
    std::wstring path(self, length);
    size_t hookDir = path.find_last_of(L"\\/");
    if (hookDir == std::wstring::npos) {
        return std::wstring();
    }
    size_t rootDir = path.find_last_of(L"\\/", hookDir - 1);
    if (rootDir == std::wstring::npos) {
        return std::wstring();
    }
    return path.substr(0, rootDir);
}

std::wstring DefaultLocalProxyPath() {
    std::wstring root = InstallationRoot();
    return root.empty() ? std::wstring() : root + L"\\hook.local-proxy";
}

bool HookDisabledByFile() {
    std::wstring root = InstallationRoot();
    if (root.empty()) {
        return false;
    }
    std::wstring marker = root + L"\\hook.disabled";
    DWORD attributes = GetFileAttributesW(marker.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

std::wstring ReadEnvironment(const wchar_t* name) {
    DWORD required = GetEnvironmentVariableW(name, nullptr, 0);
    if (required == 0) {
        return std::wstring();
    }
    std::vector<wchar_t> value(required);
    DWORD written = GetEnvironmentVariableW(name, value.data(), required);
    if (written == 0 || written >= required) {
        return std::wstring();
    }
    return std::wstring(value.data(), written);
}

bool ReadFileData(const std::wstring& path, std::string* data, DWORD maximumBytes) {
    if (data == nullptr || path.empty()) {
        return false;
    }
    WIN32_FILE_ATTRIBUTE_DATA attributes{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes) ||
        (attributes.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 ||
        attributes.nFileSizeHigh != 0 ||
        attributes.nFileSizeLow > maximumBytes) {
        return false;
    }
    HANDLE file = CreateFileW(
        path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    data->resize(attributes.nFileSizeLow);
    DWORD read = 0;
    const BOOL ok = data->empty() ||
        ReadFile(file, &(*data)[0], attributes.nFileSizeLow, &read, nullptr);
    CloseHandle(file);
    if (!ok || read != attributes.nFileSizeLow) {
        data->clear();
        return false;
    }
    return true;
}

std::vector<unsigned short> ReadLocalProxyPortsFile() {
    std::string data;
    if (!ReadFileData(DefaultLocalProxyPath(), &data, 4096)) {
        return {};
    }
    std::wstring value(data.begin(), data.end());
    return ParseOptionalPorts(value);
}

UINT64 HashText(const std::wstring& value) {
    UINT64 hash = 1469598103934665603ULL;
    for (wchar_t character : value) {
        hash ^= static_cast<UINT64>(character);
        hash *= 1099511628211ULL;
    }
    return hash;
}

std::wstring FileSignature(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA attributes{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &attributes)) {
        return path;
    }
    wchar_t suffix[64] = {0};
    _snwprintf_s(
        suffix, _TRUNCATE, L"|%lu|%08lx%08lx",
        attributes.nFileSizeLow,
        attributes.ftLastWriteTime.dwHighDateTime,
        attributes.ftLastWriteTime.dwLowDateTime);
    return path + suffix;
}

bool IsProcessTrustBundle(const std::wstring& path) {
    std::wstring localAppData = ReadEnvironment(L"LOCALAPPDATA");
    if (path.empty() || localAppData.empty()) {
        return false;
    }
    std::wstring prefix = localAppData + L"\\AgenticGuard\\trust\\ca-";
    return path.size() >= prefix.size() &&
        _wcsnicmp(path.c_str(), prefix.c_str(), prefix.size()) == 0;
}

bool WriteProcessTrustBundle(
    const std::wstring& originalFile,
    const std::wstring& windowsRootFile,
    const std::wstring& mitmFile,
    std::wstring* output) {
    if (output == nullptr) {
        return false;
    }
    constexpr DWORD kMaximumCAFileBytes = 16 * 1024 * 1024;
    std::string original;
    std::string windowsRoot;
    std::string mitm;
    const bool hasOriginal = !originalFile.empty() &&
        ReadFileData(originalFile, &original, kMaximumCAFileBytes);
    if (!ReadFileData(windowsRootFile, &windowsRoot, kMaximumCAFileBytes) ||
        !ReadFileData(mitmFile, &mitm, kMaximumCAFileBytes)) {
        return false;
    }

    std::wstring localAppData = ReadEnvironment(L"LOCALAPPDATA");
    if (localAppData.empty()) {
        localAppData = ReadEnvironment(L"TEMP");
    }
    if (localAppData.empty()) {
        return false;
    }
    std::wstring baseDirectory = localAppData + L"\\AgenticGuard";
    std::wstring trustDirectory = baseDirectory + L"\\trust";
    CreateDirectoryW(baseDirectory.c_str(), nullptr);
    CreateDirectoryW(trustDirectory.c_str(), nullptr);

    std::wstring signature = FileSignature(
        hasOriginal ? originalFile : windowsRootFile) +
        L"|" + FileSignature(windowsRootFile) + L"|" + FileSignature(mitmFile);
    wchar_t fileName[64] = {0};
    _snwprintf_s(
        fileName, _TRUNCATE, L"\\ca-%016llx.pem",
        static_cast<unsigned long long>(HashText(signature)));
    std::wstring destination = trustDirectory + fileName;
    std::wstring temporary = destination + L".tmp." + std::to_wstring(GetCurrentProcessId());
    WIN32_FILE_ATTRIBUTE_DATA existing{};
    if (GetFileAttributesExW(destination.c_str(), GetFileExInfoStandard, &existing) &&
        (existing.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 &&
        existing.nFileSizeHigh == 0 && existing.nFileSizeLow > 0) {
        *output = destination;
        return true;
    }

    HANDLE file = CreateFileW(
        temporary.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        return false;
    }
    bool written = true;
    for (const std::string* part : {&original, &windowsRoot, &mitm}) {
        DWORD offset = 0;
        while (offset < part->size()) {
            DWORD count = 0;
            const DWORD remaining = static_cast<DWORD>(part->size() - offset);
            if (!WriteFile(file, part->data() + offset, remaining, &count, nullptr) ||
                count == 0) {
                written = false;
                break;
            }
            offset += count;
        }
        if (!written) {
            break;
        }
        const char newline = '\n';
        DWORD count = 0;
        if (!WriteFile(file, &newline, 1, &count, nullptr) || count != 1) {
            written = false;
            break;
        }
    }
    FlushFileBuffers(file);
    CloseHandle(file);
    if (!written ||
        !MoveFileExW(temporary.c_str(), destination.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(temporary.c_str());
        return false;
    }
    *output = destination;
    return true;
}

bool ContainsEnvironmentPath(const std::wstring& value, const std::wstring& path) {
    size_t start = 0;
    while (start <= value.size()) {
        size_t end = value.find(L';', start);
        if (end == std::wstring::npos) {
            end = value.size();
        }
        std::wstring entry = value.substr(start, end - start);
        while (!entry.empty() && (entry.front() == L' ' || entry.front() == L'\t')) {
            entry.erase(entry.begin());
        }
        while (!entry.empty() && (entry.back() == L' ' || entry.back() == L'\t')) {
            entry.pop_back();
        }
        if (_wcsicmp(entry.c_str(), path.c_str()) == 0) {
            return true;
        }
        if (end == value.size()) {
            break;
        }
        start = end + 1;
    }
    return false;
}

void ApplyTrustEnvironment(const Config& config) {
    (void)config;
    std::wstring root = InstallationRoot();
    if (root.empty()) {
        return;
    }
    std::wstring caDir = root + L"\\pki\\ssl-cert-dir";
    DWORD attributes = GetFileAttributesW(caDir.c_str());
    const bool caDirAvailable = attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    if (!caDirAvailable) {
        Log("trust: managed CA directory unavailable");
    }

    // A complete per-process bundle is necessary for OpenSSL clients: a single
    // PEM in SSL_CERT_DIR is not discoverable unless its filename uses the
    // OpenSSL subject hash, and NODE_EXTRA_CA_CERTS does not affect OpenSSL.
    // Keep the process's existing bundle and merge it with the complete Windows
    // root store plus the MITM root. This avoids silently dropping private or
    // vendor roots while still making every supported trust path additive.
    std::wstring sslFile = ReadEnvironment(L"SSL_CERT_FILE");
    std::wstring staleManaged = root + L"\\pki\\runtime-ca.pem";
    if (!sslFile.empty() && _wcsicmp(sslFile.c_str(), staleManaged.c_str()) == 0) {
        sslFile.clear();
    }
    std::wstring mergedSSLFile;
    if (IsProcessTrustBundle(sslFile)) {
        mergedSSLFile = sslFile;
    } else if (!WriteProcessTrustBundle(
                   sslFile,
                   root + L"\\pki\\windows-root-ca.pem",
                   root + L"\\pki\\mitm-ca.crt",
                   &mergedSSLFile)) {
        mergedSSLFile.clear();
    }
    if (!mergedSSLFile.empty()) {
        if (SetEnvironmentVariableW(L"SSL_CERT_FILE", mergedSSLFile.c_str()) != FALSE) {
            Log("trust: configured complete merged SSL_CERT_FILE");
        } else {
            Log("trust: SSL_CERT_FILE update failed (%lu)", GetLastError());
        }
    } else {
        Log("trust: merged SSL_CERT_FILE unavailable");
    }

    std::wstring sslDir = ReadEnvironment(L"SSL_CERT_DIR");
    if (caDirAvailable && !ContainsEnvironmentPath(sslDir, caDir)) {
        if (!sslDir.empty()) {
            sslDir += L";";
        }
        sslDir += caDir;
        if (SetEnvironmentVariableW(L"SSL_CERT_DIR", sslDir.c_str()) != FALSE) {
            Log("trust: appended SSL_CERT_DIR");
        } else {
            Log("trust: SSL_CERT_DIR update failed (%lu)", GetLastError());
        }
    }

    std::wstring nodeCA = root + L"\\pki\\node-extra-ca.pem";
    attributes = GetFileAttributesW(nodeCA.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
        std::wstring currentNodeCA = ReadEnvironment(L"NODE_EXTRA_CA_CERTS");
        std::wstring effectiveNodeCA = nodeCA;
        if (!currentNodeCA.empty() &&
            _wcsicmp(currentNodeCA.c_str(), nodeCA.c_str()) != 0 &&
            !IsProcessTrustBundle(currentNodeCA)) {
            std::wstring processNodeCA;
            if (WriteProcessTrustBundle(
                    currentNodeCA,
                    root + L"\\pki\\windows-root-ca.pem",
                    root + L"\\pki\\mitm-ca.crt",
                    &processNodeCA)) {
                effectiveNodeCA = processNodeCA;
            }
        }
        if (SetEnvironmentVariableW(L"NODE_EXTRA_CA_CERTS", effectiveNodeCA.c_str()) != FALSE) {
            Log("trust: configured NODE_EXTRA_CA_CERTS");
        } else {
            Log("trust: NODE_EXTRA_CA_CERTS update failed (%lu)", GetLastError());
        }
    }
}

std::wstring ReadTokenFile() {
    std::wstring path = DefaultTokenPath();
    if (path.empty()) {
        return std::wstring();
    }
    FILE* file = nullptr;
    if (_wfopen_s(&file, path.c_str(), L"rb") != 0 || file == nullptr) {
        return std::wstring();
    }
    char buffer[256] = {0};
    size_t read = fread(buffer, 1, sizeof(buffer) - 1, file);
    fclose(file);
    size_t begin = 0;
    while (begin < read && (buffer[begin] == ' ' || buffer[begin] == '\t' ||
                            buffer[begin] == '\r' || buffer[begin] == '\n')) {
        ++begin;
    }
    size_t end = read;
    while (end > begin && (buffer[end - 1] == ' ' || buffer[end - 1] == '\t' ||
                           buffer[end - 1] == '\r' || buffer[end - 1] == '\n')) {
        --end;
    }
    if (end <= begin) {
        return std::wstring();
    }
    wchar_t wide[256] = {0};
    int count = MultiByteToWideChar(CP_UTF8, 0, buffer + begin, static_cast<int>(end - begin),
                                    wide, ARRAYSIZE(wide) - 1);
    if (count <= 0) {
        return std::wstring();
    }
    return std::wstring(wide, count);
}

// LoadFallbackConfig is used when HKCU is not readable, which is the normal case
// for Chromium's sandboxed network service. The built-in endpoint matches the
// guard default; the redirect path still probes guard before redirecting, so a
// stopped guard simply passes traffic through.
void LoadFallbackConfig(Config* config) {
    config->enabled = true;
    config->requireHostnameFor443 = false;
    config->blockQUIC = false;
    config->injectChildren = true;
    config->deferChildCig = true;
    config->guard = sockaddr_in{};
    config->guard.sin_family = AF_INET;
    config->guard.sin_port = htons(18080);
    config->guard.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    config->ports.push_back(80);
    config->ports.push_back(443);
    config->logPath = DefaultLogPath();
}

void LoadConfigLocked() {
    Config config;
    bool disabledByMarker = false;
    HKEY key = nullptr;
    std::wstring address;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kConfigKey, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        LoadFallbackConfig(&config);
        address = L"127.0.0.1:18080";
    } else {
        config.enabled = ReadDword(key, L"Enabled", 0) != 0;
        config.requireHostnameFor443 = ReadDword(key, L"RequireHostname443", 0) != 0;
            config.blockQUIC = ReadDword(key, L"BlockQUIC", 0) != 0;
        config.injectChildren = ReadDword(key, L"InjectChildren", 1) != 0;
    config.deferChildCig = ReadDword(key, L"DeferChildCig", 1) != 0;
        address = ReadString(key, L"GuardAddress");
        if (!ParseGuardAddress(address, config.guard)) {
            Log("config: invalid GuardAddress; hooks stay disabled");
            config.enabled = false;
        }
        config.ports = ParsePorts(ReadString(key, L"Ports"));
        config.localProxyPorts = ParseOptionalPorts(ReadString(key, L"LocalProxyPorts"));
        config.logPath = ReadString(key, L"LogPath");
        config.clientToken = ReadString(key, L"ClientToken");
        RegCloseKey(key);
    }
    // Sandboxed Chromium helpers cannot read HKCU and use the built-in fallback
    // configuration. A read-only marker next to the DLL is visible inside those
    // sandboxes and is the authoritative stop/uninstall fuse.
    if (HookDisabledByFile() && config.enabled) {
        config.enabled = false;
        disabledByMarker = true;
    }
    if (config.clientToken.empty()) {
        config.clientToken = ReadTokenFile();
    }
    // Registry values are unreadable inside the Chromium AppContainer. Merge
    // the non-secret file fallback so local proxy forwarding still works there.
    for (unsigned short port : ReadLocalProxyPortsFile()) {
        bool found = false;
        for (unsigned short existing : config.localProxyPorts) {
            if (existing == port) {
                found = true;
                break;
            }
        }
        if (!found) {
            config.localProxyPorts.push_back(port);
        }
    }
    config.loaded = true;
    config.loadedAt = GetTickCount();
    g_config = config;
    AcquireSRWLockExclusive(&g_logLock);
    g_logPath = config.logPath;
    ReleaseSRWLockExclusive(&g_logLock);
    if (disabledByMarker) {
        Log("config: disabled by hook.disabled marker");
    }

    char ports[256] = {0};
    for (size_t index = 0; index < config.ports.size(); ++index) {
        char item[16];
        sprintf_s(item, "%u,", static_cast<unsigned>(config.ports[index]));
        strcat_s(ports, item);
    }
    Log("config: enabled=%d guard=%s ports=%s requireHostname443=%d",
        config.enabled ? 1 : 0,
        [&]() {
            static thread_local char narrow[128];
            if (address.empty()) {
                return "<none>";
            }
            int length = WideCharToMultiByte(
                CP_UTF8, 0, address.c_str(), -1, narrow, sizeof(narrow), nullptr, nullptr);
            return length > 0 ? narrow : "<invalid>";
        }(),
        ports, config.requireHostnameFor443 ? 1 : 0);
    Log("config: blockQUIC=%d", config.blockQUIC ? 1 : 0);
    Log("config: injectChildren=%d", config.injectChildren ? 1 : 0);
    Log("config: deferChildCig=%d", config.deferChildCig ? 1 : 0);
    Log("config: identityToken=%d", config.clientToken.empty() ? 0 : 1);
    char localProxyPorts[256] = {0};
    for (size_t index = 0; index < config.localProxyPorts.size(); ++index) {
        char item[16];
        sprintf_s(item, "%u,", static_cast<unsigned>(config.localProxyPorts[index]));
        strcat_s(localProxyPorts, item);
    }
    Log("config: localProxyPorts=%s", localProxyPorts);
}

void RefreshConfig() {
    AcquireSRWLockExclusive(&g_lock);
    bool stale = !g_config.loaded || (GetTickCount() - g_config.loadedAt) > kConfigRefreshMs;
    if (stale) {
        LoadConfigLocked();
    }
    ReleaseSRWLockExclusive(&g_lock);
}

Config SnapshotConfig() {
    AcquireSRWLockShared(&g_lock);
    Config copy = g_config;
    ReleaseSRWLockShared(&g_lock);
    return copy;
}

// -------------------------------------------------------------- DNS cache ---

struct AddressKey {
    int family = 0;
    unsigned char bytes[16] = {0};

    bool operator<(const AddressKey& other) const {
        if (family != other.family) {
            return family < other.family;
        }
        return memcmp(bytes, other.bytes, sizeof(bytes)) < 0;
    }
};

SRWLOCK g_nameLock = SRWLOCK_INIT;
std::map<AddressKey, std::wstring> g_nameCache;

AddressKey KeyFromSockaddr(const sockaddr* address) {
    AddressKey key;
    if (address == nullptr) {
        return key;
    }
    if (address->sa_family == AF_INET) {
        const sockaddr_in* v4 = reinterpret_cast<const sockaddr_in*>(address);
        key.family = AF_INET;
        memcpy(key.bytes, &v4->sin_addr, 4);
    } else if (address->sa_family == AF_INET6) {
        const sockaddr_in6* v6 = reinterpret_cast<const sockaddr_in6*>(address);
        key.family = AF_INET6;
        memcpy(key.bytes, &v6->sin6_addr, 16);
    }
    return key;
}

void CacheName(const sockaddr* address, const wchar_t* name);
void CacheNameLocked(const sockaddr* address, const wchar_t* name);

// --- ProxyLane-style dummy DNS -------------------------------------------
// DNS answers handed to the application are rewritten into 198.18.0.0/15
// (RFC 2544 benchmarking space). The real address never reaches the app, so a
// fake IP can never collide with VPN routes, and connect() always knows the
// hostname without a reverse lookup. Private destinations and internal names
// are left untouched so VPN split DNS keeps working.
SRWLOCK g_fakeLock = SRWLOCK_INIT;
std::unordered_map<uint32_t, std::wstring> g_fakeNames;
uint32_t g_nextFake = 0;
const uint32_t kFakeBase = 0xC6120001;  // 198.18.0.1
const uint32_t kFakeLast = 0xC613FFFE;  // 198.19.255.254

bool IsPrivateAddress(const sockaddr* address) {
    if (address == nullptr) {
        return false;
    }
    if (address->sa_family == AF_INET) {
        uint32_t ip = ntohl(reinterpret_cast<const sockaddr_in*>(address)->sin_addr.s_addr);
        if ((ip >> 24) == 10 || (ip >> 24) == 127) return true;
        if ((ip >> 20) == 0xAC1) return true;              // 172.16/12
        if ((ip >> 16) == 0xC0A8) return true;             // 192.168/16
        if ((ip >> 16) == 0xA9FE) return true;             // 169.254/16
        if ((ip >> 24) == 100 && (ip >> 22) == 0x19) return true;  // 100.64/10 CGNAT (VPN)
        return false;
    }
    if (address->sa_family == AF_INET6) {
        const auto* v6 = reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr.u.Byte;
        if (IN6_IS_ADDR_LOOPBACK(reinterpret_cast<const IN6_ADDR*>(v6))) return true;
        if (IN6_IS_ADDR_LINKLOCAL(reinterpret_cast<const IN6_ADDR*>(v6))) return true;
        return (v6[0] & 0xFE) == 0xFC;                      // unique local fc00::/7
    }
    return false;
}

bool IsInternalHost(const wchar_t* name) {
    if (name == nullptr || *name == L'\0') {
        return true;
    }
    std::wstring value(name);
    for (auto& ch : value) {
        ch = static_cast<wchar_t>(towlower(ch));
    }
    if (value.find(L'.') == std::wstring::npos) {
        return true;  // single-label NetBIOS name
    }
    for (const wchar_t* suffix : {L".local", L".lan", L".internal", L".corp", L".home", L".intranet"}) {
        if (value.size() >= wcslen(suffix) && value.compare(value.size() - wcslen(suffix), wcslen(suffix), suffix) == 0) {
            return true;
        }
    }
    return false;
}

bool IsFakeAddress(const sockaddr* address) {
    if (address == nullptr) {
        return false;
    }
    uint32_t ip = 0;
    if (address->sa_family == AF_INET) {
        ip = ntohl(reinterpret_cast<const sockaddr_in*>(address)->sin_addr.s_addr);
    } else if (address->sa_family == AF_INET6) {
        const auto* v6 = reinterpret_cast<const sockaddr_in6*>(address);
        const auto* bytes = v6->sin6_addr.u.Byte;
        if (!IN6_IS_ADDR_V4MAPPED(reinterpret_cast<const IN6_ADDR*>(bytes))) {
            return false;
        }
        uint32_t network = 0;
        memcpy(&network, bytes + 12, sizeof(network));
        ip = ntohl(network);
    } else {
        return false;
    }
    return ip >= 0xC6120000 && ip <= 0xC613FFFF;
}

uint32_t FakeAddressValue(const sockaddr* address) {
    if (address == nullptr) {
        return 0;
    }
    if (address->sa_family == AF_INET) {
        return ntohl(reinterpret_cast<const sockaddr_in*>(address)->sin_addr.s_addr);
    }
    if (address->sa_family == AF_INET6) {
        const auto* bytes = reinterpret_cast<const sockaddr_in6*>(address)->sin6_addr.u.Byte;
        if (IN6_IS_ADDR_V4MAPPED(reinterpret_cast<const IN6_ADDR*>(bytes))) {
            uint32_t network = 0;
            memcpy(&network, bytes + 12, sizeof(network));
            return ntohl(network);
        }
    }
    return 0;
}

uint32_t AllocateFake(const std::wstring& name) {
    AcquireSRWLockExclusive(&g_fakeLock);
    if (g_nextFake < kFakeBase || g_nextFake > kFakeLast ||
        g_fakeNames.size() >= kMaxFakeEntries) {
        if (g_fakeNames.size() >= kMaxFakeEntries) {
            g_fakeNames.clear();
        }
        g_nextFake = kFakeBase;
    }
    uint32_t fake = g_nextFake++;
    g_fakeNames[fake] = name;
    ReleaseSRWLockExclusive(&g_fakeLock);
    return fake;
}

bool LookupFake(uint32_t fake, std::wstring* name) {
    AcquireSRWLockShared(&g_fakeLock);
    auto item = g_fakeNames.find(fake);
    if (item != g_fakeNames.end()) {
        *name = item->second;
        ReleaseSRWLockShared(&g_fakeLock);
        return true;
    }
    ReleaseSRWLockShared(&g_fakeLock);
    return false;
}

// Rewrites every IPv4 answer into the fake pool, remembering the hostname.
void RewriteToFake(ADDRINFOW* list, const wchar_t* name) {
    if (name == nullptr || IsInternalHost(name)) {
        return;
    }
    for (ADDRINFOW* item = list; item != nullptr; item = item->ai_next) {
        if (item->ai_family != AF_INET || item->ai_addr == nullptr || IsPrivateAddress(item->ai_addr)) {
            continue;
        }
        auto* v4 = reinterpret_cast<sockaddr_in*>(item->ai_addr);
        if (IsFakeAddress(item->ai_addr)) {
            continue;
        }
        uint32_t fake = AllocateFake(name);
        v4->sin_addr.s_addr = htonl(fake);
        CacheName(item->ai_addr, name);
    }
}

void CacheName(const sockaddr* address, const wchar_t* name) {
    if (address == nullptr || name == nullptr || name[0] == L'\0') {
        return;
    }
    AddressKey key = KeyFromSockaddr(address);
    if (key.family == 0) {
        return;
    }
    std::wstring host(name);
    if (!host.empty() && host[0] == L'.') {
        host.erase(0, 1);
    }
    if (host.empty()) {
        return;
    }
    AcquireSRWLockExclusive(&g_nameLock);
    if (g_nameCache.size() >= kMaxNameCacheEntries) {
        g_nameCache.clear();
    }
    g_nameCache[key] = host;
    ReleaseSRWLockExclusive(&g_nameLock);
}

std::wstring LookupName(const sockaddr* address) {
    AddressKey key = KeyFromSockaddr(address);
    if (key.family == 0) {
        return std::wstring();
    }
    AcquireSRWLockShared(&g_nameLock);
    auto found = g_nameCache.find(key);
    std::wstring host = found == g_nameCache.end() ? std::wstring() : found->second;
    ReleaseSRWLockShared(&g_nameLock);
    return host;
}

// POD-only so the SEH wrapper does not require C++ object unwinding.
bool ReverseName(const sockaddr* address, wchar_t* host, int hostLength) {
    if (address == nullptr || host == nullptr || hostLength <= 0) {
        return false;
    }
    socklen_t length = address->sa_family == AF_INET6 ? (socklen_t)sizeof(sockaddr_in6) : (socklen_t)sizeof(sockaddr_in);
    return GetNameInfoW(address, length, host, hostLength, nullptr, 0, NI_NAMEREQD) == 0;
}

bool SafeReverseNameUncached(const sockaddr* address, wchar_t* host, int hostLength) {
    __try {
        return ReverseName(address, host, hostLength);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// ------------------------------------------------------------ socket state ---

SRWLOCK g_socketLock = SRWLOCK_INIT;
std::map<SOCKET, sockaddr_storage> g_originalTargets;
SRWLOCK g_completionLock = SRWLOCK_INIT;

struct CompletionBinding {
    HANDLE port = nullptr;
    ULONG_PTR key = 0;
};

std::unordered_map<SOCKET, CompletionBinding> g_completionPorts;

void RememberCompletionPort(SOCKET socket, HANDLE port, ULONG_PTR key) {
    if (socket == INVALID_SOCKET || port == nullptr) {
        return;
    }
    AcquireSRWLockExclusive(&g_completionLock);
    if (g_completionPorts.size() > 8192) {
        g_completionPorts.clear();
    }
    g_completionPorts[socket] = CompletionBinding{port, key};
    ReleaseSRWLockExclusive(&g_completionLock);
}

bool RecallCompletionPort(SOCKET socket, HANDLE* port, ULONG_PTR* key) {
    if (port == nullptr || key == nullptr) {
        return false;
    }
    AcquireSRWLockShared(&g_completionLock);
    auto found = g_completionPorts.find(socket);
    bool present = found != g_completionPorts.end();
    CompletionBinding binding;
    if (present) {
        binding = found->second;
    }
    ReleaseSRWLockShared(&g_completionLock);
    if (!present) {
        return false;
    }
    *port = binding.port;
    *key = binding.key;
    return true;
}

void ForgetCompletionPort(SOCKET socket) {
    AcquireSRWLockExclusive(&g_completionLock);
    g_completionPorts.erase(socket);
    ReleaseSRWLockExclusive(&g_completionLock);
}

void RememberTarget(SOCKET socket, const sockaddr* address, int length) {
    if (socket == INVALID_SOCKET || address == nullptr || length <= 0 || length > (int)sizeof(sockaddr_storage)) {
        return;
    }
    sockaddr_storage storage;
    memset(&storage, 0, sizeof(storage));
    memcpy(&storage, address, length);
    AcquireSRWLockExclusive(&g_socketLock);
    if (g_originalTargets.size() > 4096) {
        g_originalTargets.clear();
    }
    g_originalTargets[socket] = storage;
    ReleaseSRWLockExclusive(&g_socketLock);
}

bool RecallTarget(SOCKET socket, sockaddr* address, int* length) {
    AcquireSRWLockShared(&g_socketLock);
    auto found = g_originalTargets.find(socket);
    bool present = found != g_originalTargets.end();
    sockaddr_storage storage;
    if (present) {
        storage = found->second;
    }
    ReleaseSRWLockShared(&g_socketLock);
    if (!present || address == nullptr || length == nullptr) {
        return false;
    }
    int size = storage.ss_family == AF_INET6 ? (int)sizeof(sockaddr_in6) : (int)sizeof(sockaddr_in);
    if (*length < size) {
        return false;
    }
    memcpy(address, &storage, size);
    *length = size;
    return true;
}

void ForgetTarget(SOCKET socket) {
    AcquireSRWLockExclusive(&g_socketLock);
    g_originalTargets.erase(socket);
    ReleaseSRWLockExclusive(&g_socketLock);
}

// Application socket modes. Chromium keeps its sockets non-blocking and drives
// them through an event loop, so the redirect must report WSAEWOULDBLOCK the way
// a real asynchronous connect does instead of returning immediate success.
SRWLOCK g_modeLock = SRWLOCK_INIT;
std::map<SOCKET, bool> g_nonBlocking;

void RememberSocketMode(SOCKET socket, bool nonBlocking) {
    if (socket == INVALID_SOCKET) {
        return;
    }
    AcquireSRWLockExclusive(&g_modeLock);
    if (g_nonBlocking.size() > 8192) {
        g_nonBlocking.clear();
    }
    g_nonBlocking[socket] = nonBlocking;
    ReleaseSRWLockExclusive(&g_modeLock);
}

bool IsNonBlocking(SOCKET socket) {
    AcquireSRWLockShared(&g_modeLock);
    auto found = g_nonBlocking.find(socket);
    bool nonBlocking = found != g_nonBlocking.end() && found->second;
    ReleaseSRWLockShared(&g_modeLock);
    return nonBlocking;
}

void ForgetSocketMode(SOCKET socket) {
    AcquireSRWLockExclusive(&g_modeLock);
    g_nonBlocking.erase(socket);
    ReleaseSRWLockExclusive(&g_modeLock);
}

// ---------------------------------------------------------------- helpers ---

// Real Winsock entry point, resolved during hook installation. The guard probe
// and the tunnel handshake call it directly so they can never recurse into our
// own hooks.
int (WSAAPI* g_realConnect)(SOCKET, const struct sockaddr*, int) = nullptr;

unsigned short PortOf(const sockaddr* address);

bool IsLoopbackOrGuard(const sockaddr* address, const Config& config) {
    if (address == nullptr) {
        return true;
    }
    if (address->sa_family == AF_INET) {
        const sockaddr_in* v4 = reinterpret_cast<const sockaddr_in*>(address);
        unsigned long host = ntohl(v4->sin_addr.s_addr);
        if ((host >> 24) == 127) {
            return true;
        }
        if (v4->sin_addr.s_addr == config.guard.sin_addr.s_addr && v4->sin_port == config.guard.sin_port) {
            return true;
        }
        return false;
    }
    if (address->sa_family == AF_INET6) {
        const sockaddr_in6* v6 = reinterpret_cast<const sockaddr_in6*>(address);
        const unsigned char* bytes = v6->sin6_addr.s6_addr;
        bool loopback = true;
        for (int index = 0; index < 15; ++index) {
            if (bytes[index] != 0) {
                loopback = false;
                break;
            }
        }
        return loopback && bytes[15] == 1;
    }
    return true;
}

bool InterceptedPort(unsigned short port, const Config& config) {
    for (unsigned short candidate : config.ports) {
        if (candidate == port) {
            return true;
        }
    }
    return false;
}

bool ContainsLocalProxyPort(unsigned short port, const Config& config) {
    for (unsigned short candidate : config.localProxyPorts) {
        if (candidate == port) {
            return true;
        }
    }
    return false;
}

bool IsLoopbackAddress(const sockaddr* address) {
    if (address == nullptr) {
        return false;
    }
    if (address->sa_family == AF_INET) {
        const sockaddr_in* v4 = reinterpret_cast<const sockaddr_in*>(address);
        return (ntohl(v4->sin_addr.s_addr) >> 24) == 127;
    }
    if (address->sa_family == AF_INET6) {
        const sockaddr_in6* v6 = reinterpret_cast<const sockaddr_in6*>(address);
        const unsigned char* bytes = v6->sin6_addr.s6_addr;
        for (int index = 0; index < 15; ++index) {
            if (bytes[index] != 0) {
                return false;
            }
        }
        return bytes[15] == 1;
    }
    return false;
}

bool IsConfiguredLocalProxy(const sockaddr* address, const Config& config) {
    if (!IsLoopbackAddress(address) || !ContainsLocalProxyPort(PortOf(address), config)) {
        return false;
    }
    if (address->sa_family == AF_INET) {
        const sockaddr_in* v4 = reinterpret_cast<const sockaddr_in*>(address);
        if (v4->sin_addr.s_addr == config.guard.sin_addr.s_addr &&
            v4->sin_port == config.guard.sin_port) {
            return false;
        }
    }
    return true;
}

int SocketType(SOCKET socket) {
    int type = 0;
    int length = sizeof(type);
    if (getsockopt(socket, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &length) != 0) {
        return -1;
    }
    return type;
}

unsigned short PortOf(const sockaddr* address) {
    if (address == nullptr) {
        return 0;
    }
    if (address->sa_family == AF_INET) {
        return ntohs(reinterpret_cast<const sockaddr_in*>(address)->sin_port);
    }
    if (address->sa_family == AF_INET6) {
        return ntohs(reinterpret_cast<const sockaddr_in6*>(address)->sin6_port);
    }
    return 0;
}

std::wstring Authority(const sockaddr* address, unsigned short port, const std::wstring& name) {
    wchar_t buffer[512];
    if (!name.empty()) {
        _snwprintf_s(buffer, _TRUNCATE, L"%s:%hu", name.c_str(), port);
        return std::wstring(buffer);
    }
    wchar_t host[INET6_ADDRSTRLEN] = {0};
    if (address->sa_family == AF_INET6) {
        const sockaddr_in6* v6 = reinterpret_cast<const sockaddr_in6*>(address);
        InetNtopW(AF_INET6, &v6->sin6_addr, host, INET6_ADDRSTRLEN);
        _snwprintf_s(buffer, _TRUNCATE, L"[%s]:%hu", host, port);
    } else {
        const sockaddr_in* v4 = reinterpret_cast<const sockaddr_in*>(address);
        InetNtopW(AF_INET, &v4->sin_addr, host, INET6_ADDRSTRLEN);
        _snwprintf_s(buffer, _TRUNCATE, L"%s:%hu", host, port);
    }
    return std::wstring(buffer);
}

bool WaitWritable(SOCKET socket, DWORD timeoutMs) {
    WSAPOLLFD descriptor;
    descriptor.fd = socket;
    descriptor.events = POLLWRNORM;
    descriptor.revents = 0;
    int result = WSAPoll(&descriptor, 1, static_cast<INT>(timeoutMs));
    return result > 0 && (descriptor.revents & (POLLWRNORM | POLLERR | POLLHUP)) != 0;
}

bool WaitReadable(SOCKET socket, DWORD timeoutMs) {
    WSAPOLLFD descriptor;
    descriptor.fd = socket;
    descriptor.events = POLLRDNORM;
    descriptor.revents = 0;
    int result = WSAPoll(&descriptor, 1, static_cast<INT>(timeoutMs));
    return result > 0 && (descriptor.revents & (POLLRDNORM | POLLERR | POLLHUP)) != 0;
}

bool GuardAddressForSocket(
    const Config& config,
    const sockaddr* destination,
    sockaddr_storage* storage,
    int* length) {
    if (storage == nullptr || length == nullptr) {
        return false;
    }
    if (destination != nullptr && destination->sa_family == AF_INET6) {
        auto* mapped = reinterpret_cast<sockaddr_in6*>(storage);
        mapped->sin6_family = AF_INET6;
        mapped->sin6_port = config.guard.sin_port;
        // Windows dual-stack sockets reach the IPv4 loopback listener through
        // its v4-mapped address without requiring Guard to open a second socket.
        mapped->sin6_addr.s6_addr[10] = 0xff;
        mapped->sin6_addr.s6_addr[11] = 0xff;
        memcpy(&mapped->sin6_addr.s6_addr[12], &config.guard.sin_addr, 4);
        *length = sizeof(sockaddr_in6);
        return true;
    }
    memcpy(storage, &config.guard, sizeof(config.guard));
    *length = sizeof(config.guard);
    return true;
}

// Returns true when a connection to the guard listener is currently possible.
bool GuardReachableUncached(const Config& config) {
    static SRWLOCK probeLock = SRWLOCK_INIT;
    static DWORD checkedAt = 0;
    static bool reachable = false;

    DWORD now = GetTickCount();
    AcquireSRWLockExclusive(&probeLock);
    bool cached = checkedAt != 0 && (now - checkedAt) < kGuardProbeCacheMs;
    bool result = reachable;
    ReleaseSRWLockExclusive(&probeLock);
    if (cached) {
        return result;
    }

    SOCKET probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (probe == INVALID_SOCKET) {
        return false;
    }
    u_long nonBlocking = 1;
    ioctlsocket(probe, FIONBIO, &nonBlocking);
    int connectResult = g_realConnect(probe, reinterpret_cast<const sockaddr*>(&config.guard), sizeof(config.guard));
    bool connected = connectResult == 0;
    if (!connected && WSAGetLastError() == WSAEWOULDBLOCK) {
        if (WaitWritable(probe, kGuardProbeTimeoutMs)) {
            int error = 0;
            int length = sizeof(error);
            if (getsockopt(probe, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length) == 0 && error == 0) {
                connected = true;
            }
        }
    }
    closesocket(probe);

    AcquireSRWLockExclusive(&probeLock);
    checkedAt = now;
    reachable = connected;
    ReleaseSRWLockExclusive(&probeLock);
    return connected;
}

// Performs the CONNECT handshake on the application's socket. The socket may be
// blocking or non-blocking; the mode is never modified.
bool EstablishTunnel(
    SOCKET socket,
    const Config& config,
    const wchar_t* authority,
    unsigned short port,
    const sockaddr* destination) {
    sockaddr_storage guardAddress{};
    int guardAddressLength = 0;
    if (!GuardAddressForSocket(config, destination, &guardAddress, &guardAddressLength)) {
        Log("tunnel: determine destination family failed");
        return false;
    }
    int connectResult = g_realConnect(
        socket,
        reinterpret_cast<const sockaddr*>(&guardAddress),
        guardAddressLength);
    if (connectResult == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK) {
        Log("tunnel: connect to guard failed (%d)", WSAGetLastError());
        return false;
    }
    if (connectResult != 0) {
        if (!WaitWritable(socket, kTunnelTimeoutMs)) {
            Log("tunnel: guard connect timed out");
            return false;
        }
        int error = 0;
        int length = sizeof(error);
        if (getsockopt(socket, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length) != 0 || error != 0) {
            Log("tunnel: guard connect error (%d)", error);
            return false;
        }
    }

    wchar_t wideRequest[4096];
    int wideLength = _snwprintf_s(wideRequest, _TRUNCATE,
        L"CONNECT %ls HTTP/1.1\r\nHost: %ls\r\nUser-Agent: AgenticGuard-Hook\r\n"
        L"X-AgenticGuard-Target-Scheme: %hs\r\nX-AgenticGuard-Mode: hook\r\n"
        L"X-AgenticGuard-Client-PID: %lu\r\nX-AgenticGuard-Process-Path: %ls\r\n"
        L"X-AgenticGuard-Client-Name: %ls\r\nX-AgenticGuard-Client-Token: %ls\r\n\r\n",
        authority, authority, port == 443 ? "https" : "http",
        GetCurrentProcessId(), g_processPath.c_str(), g_processName.c_str(),
        config.clientToken.c_str());
    if (wideLength <= 0) {
        Log("tunnel: request formatting failed");
        return false;
    }
    char request[6144];
    int requestLength = WideCharToMultiByte(CP_UTF8, 0, wideRequest, wideLength, request,
                                            static_cast<int>(sizeof(request)) - 1, nullptr, nullptr);
    if (requestLength <= 0) {
        Log("tunnel: request encoding failed");
        return false;
    }

    int sent = 0;
    DWORD deadline = GetTickCount() + kTunnelTimeoutMs;
    while (sent < requestLength) {
        int written = send(socket, request + sent, requestLength - sent, 0);
        if (written > 0) {
            sent += written;
            continue;
        }
        int error = WSAGetLastError();
        if (error != WSAEWOULDBLOCK) {
            Log("tunnel: send failed (%d)", error);
            return false;
        }
        if (GetTickCount() > deadline) {
            Log("tunnel: send timed out");
            return false;
        }
        WaitWritable(socket, 200);
    }

    char response[kMaxTunnelHeaderBytes];
    size_t received = 0;
    while (received < sizeof(response) - 1) {
        int read = recv(socket, response + received, static_cast<int>(sizeof(response) - 1 - received), 0);
        if (read > 0) {
            received += static_cast<size_t>(read);
            response[received] = '\0';
            if (strstr(response, "\r\n\r\n") != nullptr) {
                break;
            }
            continue;
        }
        int error = WSAGetLastError();
        if (error != WSAEWOULDBLOCK) {
            Log("tunnel: recv failed (%d)", error);
            return false;
        }
        if (GetTickCount() > deadline) {
            Log("tunnel: response timed out");
            return false;
        }
        WaitReadable(socket, 200);
    }
    if (received == 0 || strstr(response, "\r\n\r\n") == nullptr) {
        Log("tunnel: incomplete response");
        return false;
    }
    if (_strnicmp(response, "HTTP/1.", 7) != 0) {
        Log("tunnel: unexpected response");
        return false;
    }
    char* status = strchr(response, ' ');
    int code = status != nullptr ? atoi(status + 1) : 0;
    if (code != 200) {
        Log("tunnel: guard rejected CONNECT with %d", code);
        WSASetLastError(WSAECONNREFUSED);
        return false;
    }
    return true;
}

// ------------------------------------------------------- child injection ---
//
// Chromium puts the sandbox mitigation policy into the process creation
// attributes, so a child is signature-only from its first instruction and an
// unsigned LoadLibrary injected later is rejected. ProxyLane solves this by
// deferring just the code-integrity (CIG) bits for the creation call, injecting
// the hook DLL into the suspended child, restoring the caller's memory, and
// having the injected module re-apply the original policy with
// SetProcessMitigationPolicy. The same mechanism is used here:
//   * find the caller's PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY storage,
//   * clear only the BLOCK_NON_MICROSOFT_BINARIES bits while the child is created,
//   * pass the original flags to the child in _AG_DEFERRED_CIG,
//   * restore the caller's memory right after CreateProcessW returns,
//   * RestoreDeferredCig() re-enables CIG once the hooks are installed.
// Arbitrary Code Guard (dynamic code) is not deferred: it cannot be re-enabled
// from inside the process, and Detours cannot patch code pages while it is on.

typedef BOOL (WINAPI* AG_CREATE_PROCESS_W)(
    LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD,
    LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef BOOL (WINAPI* AG_IS_WOW64_PROCESS2)(HANDLE, USHORT*, USHORT*);
typedef BOOL (WINAPI* AG_SET_PROCESS_MITIGATION_POLICY)(int, PVOID, SIZE_T);

typedef BOOL (WINAPI* AG_CREATE_PROCESS_AS_USER_W)(
    HANDLE, LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD,
    LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef BOOL (WINAPI* AG_CREATE_PROCESS_WITH_TOKEN_W)(
    HANDLE, DWORD, LPCWSTR, LPWSTR, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);

AG_CREATE_PROCESS_W g_realCreateProcessW = nullptr;
AG_CREATE_PROCESS_AS_USER_W g_realCreateProcessAsUserW = nullptr;
AG_CREATE_PROCESS_WITH_TOKEN_W g_realCreateProcessWithTokenW = nullptr;
AG_IS_WOW64_PROCESS2 g_isWow64Process2 = nullptr;

constexpr DWORD_PTR kAttributeMitigationPolicy = 0x00020007;
constexpr DWORD64 kBlockNonMicrosoftBinariesMask = 0x3ULL << 44;
constexpr DWORD64 kBlockNonMicrosoftBinariesAlwaysOn = 0x1ULL << 44;
constexpr DWORD64 kBlockNonMicrosoftBinariesAllowStore = 0x3ULL << 44;
constexpr DWORD kProcessSignaturePolicy = 8;
constexpr DWORD_PTR kDeferredCigMaskFlags = 0x3;  // MicrosoftSignedOnly | StoreSignedOnly
const wchar_t kDeferredCigVariable[] = L"_AG_DEFERRED_CIG";

struct AttributeEntry {
    DWORD_PTR attribute;
    SIZE_T size;
    PVOID value;
};

struct MitigationDeferral {
    DWORD64* policy = nullptr;
    DWORD64 original = 0;
    DWORD signatureFlags = 0;
    bool deferred = false;

    void Defer() {
        if (policy == nullptr) {
            return;
        }
        original = *policy;
        const DWORD64 bits = original & kBlockNonMicrosoftBinariesMask;
        if (bits == 0) {
            return;
        }
        signatureFlags = bits == kBlockNonMicrosoftBinariesAllowStore ? kDeferredCigMaskFlags : 0x1;
        *policy = original & ~kBlockNonMicrosoftBinariesMask;
        deferred = true;
    }

    void Restore() {
        if (!deferred || policy == nullptr) {
            return;
        }
        *policy = original;
        deferred = false;
    }
};

// Walks the opaque PROC_THREAD_ATTRIBUTE_LIST: a small header followed by
// {attribute, size, value} entries. Anything unexpected aborts the search.
DWORD64* FindMitigationPolicyEntry(LPPROC_THREAD_ATTRIBUTE_LIST list, SIZE_T* outSize) {
    *outSize = 0;
    if (list == nullptr) {
        return nullptr;
    }
    __try {
        const BYTE* bytes = reinterpret_cast<const BYTE*>(list);
        const DWORD count = *reinterpret_cast<const DWORD*>(bytes + 4);
        if (count == 0 || count > 64) {
            return nullptr;
        }
#ifdef _WIN64
        const size_t headerSize = 24;
#else
        const size_t headerSize = 20;
#endif
        for (DWORD index = 0; index < count; ++index) {
            AttributeEntry entry;
            memcpy(&entry, bytes + headerSize + index * sizeof(AttributeEntry), sizeof(entry));
            if (entry.attribute == kAttributeMitigationPolicy &&
                entry.size >= sizeof(DWORD64) && entry.value != nullptr) {
                *outSize = entry.size;
                return reinterpret_cast<DWORD64*>(entry.value);
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return nullptr;
}

DWORD64* FindMitigationPolicyInStartupInfo(LPSTARTUPINFOW startupInfo, SIZE_T* outSize) {
    *outSize = 0;
    if (startupInfo == nullptr || startupInfo->cb < sizeof(STARTUPINFOEXW)) {
        return nullptr;
    }
    const STARTUPINFOEXW* extended = reinterpret_cast<const STARTUPINFOEXW*>(startupInfo);
    return FindMitigationPolicyEntry(extended->lpAttributeList, outSize);
}

// Copies the environment and appends the deferral marker. An ANSI environment
// block is refused: mixing encodings would corrupt the child environment.
bool AppendEnvironmentMarker(LPVOID callerEnvironment, DWORD creationFlags,
                             const std::wstring& marker, std::vector<wchar_t>* out) {
    out->clear();
    if (callerEnvironment != nullptr && (creationFlags & CREATE_UNICODE_ENVIRONMENT) == 0) {
        return false;
    }
    LPWCH owned = nullptr;
    const wchar_t* source = nullptr;
    if (callerEnvironment != nullptr) {
        source = reinterpret_cast<const wchar_t*>(callerEnvironment);
    } else {
        owned = GetEnvironmentStringsW();
        if (owned == nullptr) {
            return false;
        }
        source = owned;
    }
    const size_t nameLength = wcslen(kDeferredCigVariable);
    for (const wchar_t* cursor = source; *cursor != L'\0';) {
        const size_t length = wcslen(cursor);
        const bool isMarker = length > nameLength &&
            _wcsnicmp(cursor, kDeferredCigVariable, nameLength) == 0 &&
            cursor[nameLength] == L'=';
        if (!isMarker) {
            out->insert(out->end(), cursor, cursor + length + 1);
        }
        cursor += length + 1;
    }
    if (owned != nullptr) {
        FreeEnvironmentStringsW(owned);
    }
    out->insert(out->end(), marker.begin(), marker.end());
    out->push_back(L'\0');
    out->push_back(L'\0');
    return true;
}

// Called from the injected module after the hooks are installed: re-applies the
// signature policy that the parent deferred while creating this process.
void RestoreDeferredCig() {
    wchar_t buffer[32] = {0};
    const DWORD length = GetEnvironmentVariableW(kDeferredCigVariable, buffer, ARRAYSIZE(buffer));
    if (length == 0 || length >= ARRAYSIZE(buffer)) {
        return;
    }
    SetEnvironmentVariableW(kDeferredCigVariable, nullptr);
    const DWORD flags = static_cast<DWORD>(wcstoul(buffer, nullptr, 10));
    if (flags == 0) {
        return;
    }
    HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    if (kernel == nullptr) {
        return;
    }
    AG_SET_PROCESS_MITIGATION_POLICY setPolicy = reinterpret_cast<AG_SET_PROCESS_MITIGATION_POLICY>(
        GetProcAddress(kernel, "SetProcessMitigationPolicy"));
    if (setPolicy == nullptr) {
        Log("install: SetProcessMitigationPolicy unavailable; CIG stays deferred");
        return;
    }
    struct {
        DWORD Flags;
    } policy = {flags};
    const BOOL restored = setPolicy(kProcessSignaturePolicy, &policy, sizeof(policy));
    Log("install: restored deferred CIG flags=0x%lx ok=%d", flags, restored ? 1 : 0);
}
constexpr DWORD kChildInjectTimeoutMs = 5000;

std::wstring ToLowerCopy(const std::wstring& value) {
    std::wstring result = value;
    for (size_t index = 0; index < result.size(); ++index) {
        wchar_t ch = result[index];
        if (ch >= L'A' && ch <= L'Z') {
            result[index] = static_cast<wchar_t>(ch - L'A' + L'a');
        }
    }
    return result;
}

bool IsNetworkServiceCommand(LPCWSTR commandLine);

bool IsAgenticGuardHostProcess() {
    wchar_t path[MAX_PATH * 2];
    const DWORD length = GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
    if (length == 0 || length >= ARRAYSIZE(path)) {
        return false;
    }
    std::wstring image = ToLowerCopy(std::wstring(path, length));
    const size_t slash = image.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        image = image.substr(slash + 1);
    }
    return image == L"agenticguard-desktop.exe" || image == L"agenticguard.exe" ||
        image == L"guard.exe";
}

bool ShouldInjectChild(LPCWSTR commandLine, LPCWSTR applicationName) {
    // App policy is a process-tree policy for desktop AI clients. Chromium is
    // the important exception: only its network service needs Winsock hooks.
    // Injecting renderer/GPU/storage/crashpad helpers puts an unsigned DLL into
    // every sandboxed process, greatly increases CPU and can break the whole
    // browser when enterprise security products hook the same processes.
    //
    // Chromium launches its network service through these same process APIs.
    // Keep that creation-time path enabled so the first request is covered,
    // while leaving all other browser helpers untouched.
    const bool hasCommandLine = commandLine != nullptr && *commandLine != L'\0';
    const bool hasApplicationName = applicationName != nullptr && *applicationName != L'\0';
    if (!hasCommandLine && !hasApplicationName) {
        return false;
    }

    const std::wstring command = hasCommandLine
        ? ToLowerCopy(std::wstring(commandLine))
        : std::wstring();
    if (command.find(L"--webview-exe-name=agenticguard") != std::wstring::npos ||
        command.find(L"--webview-exe-name=agenticguard-desktop.exe") != std::wstring::npos) {
        // Injecting the unsigned proxy hook into the Guard desktop WebView makes
        // Edge's integrity checks tear down msedgewebview2. The desktop app is
        // a control surface, not an AI workload that should be proxied.
        return false;
    }
    if (IsAgenticGuardHostProcess()) {
        return false;
    }
    if (command.find(L"--type=") != std::wstring::npos) {
        return IsNetworkServiceCommand(commandLine);
    }

    // Non-browser apps (Codex, DeepSeek Harness, Electron helpers) still need
    // their process tree covered. Infrastructure helpers cannot carry useful
    // network traffic and repeatedly fail LoadLibrary in restricted tokens.
    std::wstring image;
    if (hasApplicationName) {
        image = ToLowerCopy(std::wstring(applicationName));
    } else if (!command.empty() && command[0] == L'"') {
        const size_t end = command.find(L'"', 1);
        image = command.substr(1, end == std::wstring::npos ? std::wstring::npos : end - 1);
    } else {
        const size_t end = command.find(L' ');
        image = command.substr(0, end);
    }
    const size_t slash = image.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        image = image.substr(slash + 1);
    }
    if (image == L"agenticguard-desktop.exe" || image == L"agenticguard.exe" ||
        image == L"guard.exe") {
        return false;
    }
    if (image == L"conhost.exe" || image == L"werfault.exe" ||
        image == L"crashpad_handler.exe" || image == L"reporter.exe") {
        return false;
    }
    return true;
}

// ChildDllPath resolves the hook DLL that matches the child architecture. The
// files sit next to the DLL that is already loaded in this process.
std::wstring ChildDllPath(HANDLE process) {
    if (g_module == nullptr) {
        return std::wstring();
    }
    wchar_t self[MAX_PATH * 2];
    DWORD length = GetModuleFileNameW(g_module, self, ARRAYSIZE(self));
    if (length == 0 || length >= ARRAYSIZE(self)) {
        return std::wstring();
    }
    std::wstring path(self, length);
    size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        return std::wstring();
    }
    std::wstring directory = path.substr(0, slash + 1);
    bool childIs32Bit = false;
    if (g_isWow64Process2 != nullptr) {
        USHORT processMachine = 0;
        USHORT nativeMachine = 0;
        if (g_isWow64Process2(process, &processMachine, &nativeMachine) != FALSE) {
            childIs32Bit = processMachine == IMAGE_FILE_MACHINE_I386;
        }
    } else {
        BOOL wow64 = FALSE;
        if (IsWow64Process(process, &wow64) != FALSE) {
            childIs32Bit = wow64 != FALSE;
        }
    }
    return directory + (childIs32Bit ? L"agenticguard_hook32.dll" : L"agenticguard_hook64.dll");
}

bool LoadHookIntoChild(HANDLE process, const std::wstring& dllPath) {
    if (process == nullptr || dllPath.empty()) {
        return false;
    }
    size_t bytes = (dllPath.size() + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(process, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remote == nullptr) {
        Log("child: VirtualAllocEx failed (%lu)", GetLastError());
        return false;
    }
    bool loaded = false;
    if (WriteProcessMemory(process, remote, dllPath.c_str(), bytes, nullptr) == FALSE) {
        Log("child: WriteProcessMemory failed (%lu)", GetLastError());
    } else {
        HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
        LPTHREAD_START_ROUTINE start = kernel != nullptr
            ? reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(kernel, "LoadLibraryW"))
            : nullptr;
        if (start == nullptr) {
            Log("child: LoadLibraryW address unavailable");
        } else {
            HANDLE thread = CreateRemoteThread(process, nullptr, 0, start, remote, 0, nullptr);
            if (thread == nullptr) {
                Log("child: CreateRemoteThread failed (%lu)", GetLastError());
            } else {
                DWORD wait = WaitForSingleObject(thread, kChildInjectTimeoutMs);
                DWORD exitCode = 0;
                if (wait == WAIT_OBJECT_0 && GetExitCodeThread(thread, &exitCode) != FALSE) {
                    loaded = exitCode != 0;
                    if (!loaded) {
                        Log("child: LoadLibraryW failed inside the child");
                    }
                } else {
                    Log("child: remote thread did not finish (%lu)", wait);
                }
                CloseHandle(thread);
            }
        }
    }
    VirtualFreeEx(process, remote, 0, MEM_RELEASE);
    return loaded;
}

bool WaitForChildHookReady(DWORD pid, DWORD timeoutMs) {
    if (pid == 0) {
        return false;
    }
    wchar_t eventName[128];
    _snwprintf_s(
        eventName, _TRUNCATE, L"Local\\AgenticGuardHookReady-%lu", pid);
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    while (GetTickCount64() < deadline) {
        HANDLE event = OpenEventW(SYNCHRONIZE, FALSE, eventName);
        if (event != nullptr) {
            const DWORD remaining = static_cast<DWORD>(
                deadline > GetTickCount64() ? deadline - GetTickCount64() : 0);
            const DWORD wait = WaitForSingleObject(event, remaining);
            CloseHandle(event);
            return wait == WAIT_OBJECT_0;
        }
        Sleep(10);
    }
    return false;
}

bool IsNetworkServiceCommand(LPCWSTR commandLine) {
    if (commandLine == nullptr) {
        return false;
    }
    std::wstring command = ToLowerCopy(std::wstring(commandLine));
    return command.find(L"network.mojom.networkservice") != std::wstring::npos;
}

// Shared handling for every process creation API. Chromium's sandbox creates
// helpers with CreateProcessAsUserW (restricted token), so hooking only
// CreateProcessW left a recreated network service unprotected and unproxied.
// All entry points go through the same suspend -> defer CIG -> inject -> resume
// sequence.
struct ChildLaunch {
    LPCWSTR applicationName = nullptr;
    LPWSTR commandLine = nullptr;
    LPSECURITY_ATTRIBUTES processAttributes = nullptr;
    LPSECURITY_ATTRIBUTES threadAttributes = nullptr;
    BOOL inheritHandles = FALSE;
    DWORD creationFlags = 0;
    LPVOID environment = nullptr;
    LPCWSTR currentDirectory = nullptr;
    LPSTARTUPINFOW startupInfo = nullptr;
    LPPROCESS_INFORMATION processInformation = nullptr;

    bool manage = false;
    bool callerSuspended = false;
    MitigationDeferral deferral;
    std::vector<wchar_t> childEnvironment;
    LPVOID effectiveEnvironment = nullptr;
    DWORD effectiveFlags = 0;

    void Prepare() {
        Config config = SnapshotConfig();
        manage = config.enabled && config.injectChildren &&
            ShouldInjectChild(commandLine, applicationName);
        effectiveFlags = creationFlags;
        effectiveEnvironment = environment;
        if (!manage) {
            return;
        }
        callerSuspended = (creationFlags & CREATE_SUSPENDED) != 0;
        if (config.deferChildCig && (creationFlags & EXTENDED_STARTUPINFO_PRESENT) != 0) {
            SIZE_T policySize = 0;
            deferral.policy = FindMitigationPolicyInStartupInfo(startupInfo, &policySize);
            deferral.Defer();
        }
        effectiveFlags = creationFlags | CREATE_SUSPENDED;
        if (deferral.deferred) {
            const std::wstring marker = std::wstring(kDeferredCigVariable) + L"=" +
                std::to_wstring(deferral.signatureFlags);
            if (AppendEnvironmentMarker(environment, creationFlags, marker, &childEnvironment)) {
                effectiveEnvironment = &childEnvironment[0];
                effectiveFlags |= CREATE_UNICODE_ENVIRONMENT;
                Log("child: deferred CIG flags=0x%x for the next child", deferral.signatureFlags);
            } else {
                Log("child: cannot pass the CIG marker; keeping the original policy");
                deferral.Restore();
            }
        }
    }

    void Finish(BOOL created) {
        const DWORD creationError = GetLastError();
        const bool cigDeferred = deferral.deferred;
        deferral.Restore();
        if (!manage) {
            SetLastError(creationError);
            return;
        }
        if (created != FALSE && processInformation != nullptr && processInformation->hProcess != nullptr) {
            std::wstring dllPath = ChildDllPath(processInformation->hProcess);
            bool loaded = LoadHookIntoChild(processInformation->hProcess, dllPath);
            // Only Chromium's network service must block the creator until the
            // Winsock hooks are installed. Waiting on renderers/GPU helpers can
            // deadlock their startup and previously delayed browser creation by
            // five seconds per child.
            bool ready = loaded;
            if (loaded && IsNetworkServiceCommand(commandLine)) {
                ready = WaitForChildHookReady(
                    processInformation->dwProcessId, kChildInjectTimeoutMs);
            }
            Log("child: pid=%lu dll=%ls loaded=%d ready=%d cigDeferred=%d", processInformation->dwProcessId,
                dllPath.empty() ? L"<none>" : dllPath.c_str(), loaded ? 1 : 0,
                ready ? 1 : 0, cigDeferred ? 1 : 0);
        }
        if (created != FALSE && !callerSuspended && processInformation != nullptr &&
            processInformation->hThread != nullptr) {
            ResumeThread(processInformation->hThread);
        }
        SetLastError(creationError);
    }
};

BOOL WINAPI HookCreateProcessW(LPCWSTR applicationName, LPWSTR commandLine,
                               LPSECURITY_ATTRIBUTES processAttributes,
                               LPSECURITY_ATTRIBUTES threadAttributes, BOOL inheritHandles,
                               DWORD creationFlags, LPVOID environment, LPCWSTR currentDirectory,
                               LPSTARTUPINFOW startupInfo, LPPROCESS_INFORMATION processInformation) {
    if (g_realCreateProcessW == nullptr) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    ChildLaunch launch;
    launch.applicationName = applicationName;
    launch.commandLine = commandLine;
    launch.processAttributes = processAttributes;
    launch.threadAttributes = threadAttributes;
    launch.inheritHandles = inheritHandles;
    launch.creationFlags = creationFlags;
    launch.environment = environment;
    launch.currentDirectory = currentDirectory;
    launch.startupInfo = startupInfo;
    launch.processInformation = processInformation;
    launch.Prepare();
    BOOL created = g_realCreateProcessW(applicationName, commandLine, processAttributes, threadAttributes,
                                        inheritHandles, launch.effectiveFlags, launch.effectiveEnvironment,
                                        currentDirectory, startupInfo, processInformation);
    launch.Finish(created);
    return created;
}

BOOL WINAPI HookCreateProcessAsUserW(HANDLE token, LPCWSTR applicationName, LPWSTR commandLine,
                                     LPSECURITY_ATTRIBUTES processAttributes,
                                     LPSECURITY_ATTRIBUTES threadAttributes, BOOL inheritHandles,
                                     DWORD creationFlags, LPVOID environment, LPCWSTR currentDirectory,
                                     LPSTARTUPINFOW startupInfo, LPPROCESS_INFORMATION processInformation) {
    if (g_realCreateProcessAsUserW == nullptr) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    ChildLaunch launch;
    launch.applicationName = applicationName;
    launch.commandLine = commandLine;
    launch.processAttributes = processAttributes;
    launch.threadAttributes = threadAttributes;
    launch.inheritHandles = inheritHandles;
    launch.creationFlags = creationFlags;
    launch.environment = environment;
    launch.currentDirectory = currentDirectory;
    launch.startupInfo = startupInfo;
    launch.processInformation = processInformation;
    launch.Prepare();
    BOOL created = g_realCreateProcessAsUserW(token, applicationName, commandLine, processAttributes,
                                              threadAttributes, inheritHandles, launch.effectiveFlags,
                                              launch.effectiveEnvironment, currentDirectory, startupInfo,
                                              processInformation);
    launch.Finish(created);
    return created;
}

BOOL WINAPI HookCreateProcessWithTokenW(HANDLE token, DWORD logonFlags, LPCWSTR applicationName,
                                        LPWSTR commandLine, DWORD creationFlags, LPVOID environment,
                                        LPCWSTR currentDirectory, LPSTARTUPINFOW startupInfo,
                                        LPPROCESS_INFORMATION processInformation) {
    if (g_realCreateProcessWithTokenW == nullptr) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return FALSE;
    }
    ChildLaunch launch;
    launch.applicationName = applicationName;
    launch.commandLine = commandLine;
    launch.creationFlags = creationFlags;
    launch.environment = environment;
    launch.currentDirectory = currentDirectory;
    launch.startupInfo = startupInfo;
    launch.processInformation = processInformation;
    launch.Prepare();
    BOOL created = g_realCreateProcessWithTokenW(token, logonFlags, applicationName, commandLine,
                                                 launch.effectiveFlags, launch.effectiveEnvironment,
                                                 currentDirectory, startupInfo, processInformation);
    launch.Finish(created);
    return created;
}

// The completion-routine typedef is not exported by every SDK revision, so the
// hook declares a signature-compatible one instead of relying on the header.
typedef void (CALLBACK* AG_LOAD_COMPLETION_ROUTINE)(PADDRINFOEXW, int, BOOLEAN, PVOID, LPOVERLAPPED);
// --------------------------------------------------------------- the hooks ---

int (WSAAPI* g_realWSAConnect)(SOCKET, const struct sockaddr*, int, LPWSABUF, LPWSABUF, LPQOS, LPQOS) = nullptr;
int (WSAAPI* g_realGetAddrInfoW)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*) = nullptr;
int (WSAAPI* g_realGetAddrInfoExW)(PCWSTR, PCWSTR, DWORD, LPGUID, const ADDRINFOEXW*, PADDRINFOEXW*,
                                   struct timeval*, LPOVERLAPPED, AG_LOAD_COMPLETION_ROUTINE, LPGUID) = nullptr;
int (WSAAPI* g_realGetAddrInfoA)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*) = nullptr;
int (WSAAPI* g_realGetPeerName)(SOCKET, struct sockaddr*, int*) = nullptr;
int (WSAAPI* g_realCloseSocket)(SOCKET) = nullptr;
int (WSAAPI* g_realIoctlSocket)(SOCKET, long, u_long*) = nullptr;
int (WSAAPI* g_realSendTo)(SOCKET, const char*, int, int, const struct sockaddr*, int) = nullptr;
int (WSAAPI* g_realWSASendTo)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const struct sockaddr*, int, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE) = nullptr;
BOOL (PASCAL* g_realConnectEx)(SOCKET, const struct sockaddr*, int, PVOID, DWORD, LPDWORD, LPWSAOVERLAPPED) = nullptr;
HANDLE (WINAPI* g_realCreateIoCompletionPort)(HANDLE, HANDLE, ULONG_PTR, DWORD) = nullptr;

thread_local bool t_insideHook = false;

// The structured exception handlers below only pass POD types, so they never
// require C++ object unwinding (which is what MSVC rejects with C2712 inside a
// hook that owns std::wstring locals).
bool SafeEstablishTunnel(
    SOCKET socket,
    const Config* config,
    const wchar_t* authority,
    unsigned short port,
    const sockaddr* destination) {
    __try {
        return EstablishTunnel(socket, *config, authority, port, destination);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Log("tunnel: exception during handshake");
        return false;
    }
}

bool TryRedirect(SOCKET socket, const sockaddr* address, int length, bool* redirected);
bool ResolveRealConnectAddress(
    const sockaddr* address,
    int length,
    sockaddr_storage* storage,
    int* resolvedLength);

bool GuardReachable(const Config& config) {
    ULONGLONG now = GetTickCount64();
    AcquireSRWLockShared(&g_probeLock);
    bool fresh = g_probeAt != 0 && now - g_probeAt < 3000;
    bool cached = g_probeOK;
    ReleaseSRWLockShared(&g_probeLock);
    if (fresh) {
        return cached;
    }
    bool reachable = GuardReachableUncached(config);
    AcquireSRWLockExclusive(&g_probeLock);
    g_probeAt = now;
    g_probeOK = reachable;
    ReleaseSRWLockExclusive(&g_probeLock);
    return reachable;
}

bool SafeReverseName(const sockaddr* address, wchar_t* host, int hostLength) {
    ULONGLONG now = GetTickCount64();
    AcquireSRWLockShared(&g_reverseLock);
    bool recentlyFailed = g_reverseFailedAt != 0 && now - g_reverseFailedAt < 60000;
    ReleaseSRWLockShared(&g_reverseLock);
    if (recentlyFailed) {
        return false;
    }
    if (SafeReverseNameUncached(address, host, hostLength)) {
        return true;
    }
    AcquireSRWLockExclusive(&g_reverseLock);
    g_reverseFailedAt = now;
    ReleaseSRWLockExclusive(&g_reverseLock);
    return false;
}

bool SafeTryRedirect(SOCKET socket, const sockaddr* address, int length, bool* redirected) {
    __try {
        return TryRedirect(socket, address, length, redirected);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        *redirected = false;
        return false;
    }
}

// Forward a client that is already speaking an HTTP proxy protocol to Guard.
// Unlike TryRedirect, this must not perform another CONNECT handshake: Guard is
// substituted for the configured local proxy listener and receives the client's
// original proxy request bytes.
bool TryForwardLocalProxy(SOCKET socket, const sockaddr* address) {
    RefreshConfig();
    Config config = SnapshotConfig();
    if (!config.enabled || address == nullptr ||
        SocketType(socket) != SOCK_STREAM ||
        !IsConfiguredLocalProxy(address, config)) {
        return false;
    }
    if (!GuardReachable(config)) {
        Log("local proxy: guard unreachable; passing through");
        return false;
    }
    Log("local proxy: forwarding %hu to guard", PortOf(address));
    t_insideHook = true;
    int result = g_realConnect(
        socket, reinterpret_cast<const sockaddr*>(&config.guard), sizeof(config.guard));
    int error = result == 0 ? 0 : WSAGetLastError();
    t_insideHook = false;
    if (result == 0 || error == WSAEWOULDBLOCK || error == WSAEINPROGRESS || error == WSAEALREADY) {
        return true;
    }
    Log("local proxy: guard connect failed (%d)", error);
    WSASetLastError(error);
    return false;
}

bool TryForwardLocalProxyConnectEx(
    SOCKET socket,
    const sockaddr* address,
    PVOID sendBuffer,
    DWORD sendLength,
    LPDWORD sent,
    LPWSAOVERLAPPED overlapped,
    BOOL* result) {
    if (result == nullptr) {
        return false;
    }
    *result = FALSE;
    RefreshConfig();
    Config config = SnapshotConfig();
    if (!config.enabled || address == nullptr ||
        !IsConfiguredLocalProxy(address, config)) {
        return false;
    }
    if (!GuardReachable(config)) {
        Log("local proxy: guard unreachable for ConnectEx; passing through");
        return false;
    }
    Log("local proxy: forwarding ConnectEx %hu to guard", PortOf(address));
    t_insideHook = true;
    *result = g_realConnectEx(
        socket,
        reinterpret_cast<const sockaddr*>(&config.guard),
        sizeof(config.guard),
        sendBuffer,
        sendLength,
        sent,
        overlapped);
    int error = *result ? 0 : WSAGetLastError();
    t_insideHook = false;
    if (*result || error == WSA_IO_PENDING || error == WSAEWOULDBLOCK ||
        error == WSAEINPROGRESS || error == WSAEALREADY) {
        return true;
    }
    Log("local proxy: ConnectEx guard connect failed (%d)", error);
    WSASetLastError(error);
    return false;
}

// Returns true when the call was redirected. `redirected` tells the caller
// whether the application socket must be failed (handshake consumed it).
bool TryRedirect(SOCKET socket, const sockaddr* address, int length, bool* redirected) {
    *redirected = false;
    if (t_insideHook) {
        return false;
    }
    RefreshConfig();
    Config config = SnapshotConfig();
    if (!config.enabled || address == nullptr) {
        return false;
    }
    if (address->sa_family != AF_INET && address->sa_family != AF_INET6) {
        return false;
    }
    if (SocketType(socket) != SOCK_STREAM) {
        return false;
    }
    unsigned short port = PortOf(address);
    if (!InterceptedPort(port, config)) {
        return false;
    }
    if (IsLoopbackOrGuard(address, config)) {
        return false;
    }
    std::wstring name;
    if (IsFakeAddress(address)) {
        uint32_t fake = FakeAddressValue(address);
        if (!LookupFake(fake, &name)) {
            Log("hook: fake address without mapping; failing closed");
            WSASetLastError(WSAECONNREFUSED);
            *redirected = true;
            return false;
        }
    } else {
        name = LookupName(address);
    }
    // No reverse-DNS fallback: a PTR name is not the SNI and would become a bogus
    // CONNECT target. Unknown hosts stay as IP; guard recovers the name from the
    // ClientHello SNI instead.
    Log("hook: connect port=%hu type=%d name=%ls loopback=%d proc=%ls", port, SocketType(socket),
        name.empty() ? L"<none>" : name.c_str(), IsLoopbackOrGuard(address, config) ? 1 : 0,
        g_processName.c_str());
    if (name.empty() && port == 443 && config.requireHostnameFor443) {
        Log("tunnel: skip %s: no host name for 443", "unknown");
        return false;
    }
    if (!GuardReachable(config)) {
        Log("hook: guard %s not reachable; passing through", "probe");
        return false;
    }
    Log("hook: redirecting to guard");
    std::wstring authority = Authority(address, port, name);

    t_insideHook = true;
    bool established = SafeEstablishTunnel(socket, &config, authority.c_str(), port, address);
    t_insideHook = false;
    *redirected = true;
    if (!established) {
        return false;
    }
    RememberTarget(socket, address, length);
    Log("tunnel: %ls via guard", authority.c_str());
    return true;
}

bool BlockedQuicDatagram(SOCKET socket, const sockaddr* address) {
    if (!g_config.blockQUIC || address == nullptr) {
        return false;
    }
    if (SocketType(socket) != SOCK_DGRAM) {
        return false;
    }
    return PortOf(address) == 443;
}

int WSAAPI HookConnect(SOCKET socket, const struct sockaddr* address, int length) {
    if (BlockedQuicDatagram(socket, address)) {
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    if (TryForwardLocalProxy(socket, address)) {
        if (IsNonBlocking(socket)) {
            WSASetLastError(WSAEWOULDBLOCK);
            return SOCKET_ERROR;
        }
        return 0;
    }
    bool redirected = false;
    bool redirectedOk = SafeTryRedirect(socket, address, length, &redirected);
    if (redirectedOk) {
        if (IsNonBlocking(socket)) {
            // Behave like an ordinary asynchronous connect: the caller waits for
            // writability and then reads SO_ERROR, which reports success because
            // the socket is already connected to guard.
            WSASetLastError(WSAEWOULDBLOCK);
            return SOCKET_ERROR;
        }
        return 0;
    }
    if (redirected) {
        // The socket was already pointed at the guard listener and the tunnel
        // could not be established, so a direct connect is no longer possible.
        return SOCKET_ERROR;
    }
    sockaddr_storage realAddress{};
    int realAddressLength = 0;
    if (ResolveRealConnectAddress(address, length, &realAddress, &realAddressLength)) {
        return g_realConnect(
            socket, reinterpret_cast<const sockaddr*>(&realAddress), realAddressLength);
    }
    return g_realConnect(socket, address, length);
}

int WSAAPI HookIoctlSocket(SOCKET socket, long command, u_long* argument) {
    int result = g_realIoctlSocket(socket, command, argument);
    __try {
        if (result == 0 && command == FIONBIO && argument != nullptr) {
            RememberSocketMode(socket, *argument != 0);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return result;
}

int WSAAPI HookWSAConnect(SOCKET socket, const struct sockaddr* address, int length,
                          LPWSABUF callerData, LPWSABUF calleeData, LPQOS sqos, LPQOS gqos) {
    if (BlockedQuicDatagram(socket, address)) {
        WSASetLastError(WSAECONNREFUSED);
        return SOCKET_ERROR;
    }
    bool redirected = false;
    bool redirectedOk = SafeTryRedirect(socket, address, length, &redirected);
    if (redirectedOk) {
        if (IsNonBlocking(socket)) {
            WSASetLastError(WSAEWOULDBLOCK);
            return SOCKET_ERROR;
        }
        return 0;
    }
    if (redirected) {
        return SOCKET_ERROR;
    }
    sockaddr_storage realAddress{};
    int realAddressLength = 0;
    if (ResolveRealConnectAddress(address, length, &realAddress, &realAddressLength)) {
        return g_realWSAConnect(
            socket,
            reinterpret_cast<const sockaddr*>(&realAddress),
            realAddressLength,
            callerData,
            calleeData,
            sqos,
            gqos);
    }
    return g_realWSAConnect(socket, address, length, callerData, calleeData, sqos, gqos);
}

void CacheAddrInfoW(const ADDRINFOW* result) {
    for (const ADDRINFOW* item = result; item != nullptr; item = item->ai_next) {
        if (item->ai_addr != nullptr && item->ai_canonname != nullptr) {
            CacheName(item->ai_addr, item->ai_canonname);
        }
    }
}

int WSAAPI HookGetAddrInfoW(PCWSTR name, PCWSTR service, const ADDRINFOW* hints, PADDRINFOW* result) {
    int status = g_realGetAddrInfoW(name, service, hints, result);
    if (status == 0 && result != nullptr && name != nullptr) {
        __try {
            for (const ADDRINFOW* item = *result; item != nullptr; item = item->ai_next) {
                if (item->ai_addr != nullptr) {
                    CacheName(item->ai_addr, name);
                }
            }
            CacheAddrInfoW(*result);
            RewriteToFake(const_cast<ADDRINFOW*>(*result), name);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }
    return status;
}

int WSAAPI HookGetAddrInfoExW(PCWSTR name, PCWSTR service, DWORD nameSpace, LPGUID provider,
                              const ADDRINFOEXW* hints, PADDRINFOEXW* result, struct timeval* timeout,
                              LPOVERLAPPED overlapped, AG_LOAD_COMPLETION_ROUTINE completion, LPGUID handle) {
    if (name != nullptr && *name != L'\0' && !IsInternalHost(name) &&
        (hints == nullptr || (hints->ai_flags & AI_PASSIVE) == 0)) {
        // ProxyLane's important detail: do not rewrite the provider's
        // asynchronously-owned result. Ask the provider for a synchronous
        // localhost result with caller-compatible structure fields, then replace
        // its addresses with fake IPs. This path also satisfies callers that
        // supplied an OVERLAPPED while still returning completion synchronously.
        ADDRINFOEXW localHints{};
        if (hints != nullptr) {
            localHints = *hints;
        }
        // The fake-IP table is IPv4 today. Force IPv4 rather than accidentally
        // returning ::1 and turning a remote name into a loopback connection.
        localHints.ai_family = AF_INET;
        int status = g_realGetAddrInfoExW(
            L"localhost", service, nameSpace, provider, &localHints,
            result, timeout, nullptr, nullptr, nullptr);
        if (status != 0 || result == nullptr || *result == nullptr) {
            return status;
        }
        __try {
            for (const ADDRINFOEXW* item = *result; item != nullptr; item = item->ai_next) {
                if (item->ai_addr != nullptr) {
                    CacheName(item->ai_addr, name);
                }
            }
            RewriteToFake(const_cast<ADDRINFOW*>(reinterpret_cast<const ADDRINFOW*>(*result)), name);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
        return status;
    }
    int status = g_realGetAddrInfoExW(
        name, service, nameSpace, provider, hints, result, timeout,
        overlapped, completion, handle);
    if (status == 0 && result != nullptr && name != nullptr && overlapped == nullptr) {
        __try {
            for (const ADDRINFOEXW* item = *result; item != nullptr; item = item->ai_next) {
                if (item->ai_addr != nullptr) {
                    CacheName(item->ai_addr, name);
                }
            }
            RewriteToFake(const_cast<ADDRINFOW*>(reinterpret_cast<const ADDRINFOW*>(*result)), name);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }
    return status;
}

int WSAAPI HookGetAddrInfoA(PCSTR name, PCSTR service, const ADDRINFOA* hints, PADDRINFOA* result) {
    int status = g_realGetAddrInfoA(name, service, hints, result);
    if (status == 0 && result != nullptr && name != nullptr) {
        wchar_t wide[512];
        if (MultiByteToWideChar(CP_ACP, 0, name, -1, wide, 512) > 0) {
            __try {
                for (const ADDRINFOA* item = *result; item != nullptr; item = item->ai_next) {
                    if (item->ai_addr != nullptr) {
                        CacheName(item->ai_addr, wide);
                    }
                }
                // ADDRINFOA and ADDRINFOW share the same address fields layout.
                RewriteToFake(const_cast<ADDRINFOW*>(reinterpret_cast<const ADDRINFOW*>(*result)), wide);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
            }
        }
    }
    return status;
}

int WSAAPI HookGetPeerName(SOCKET socket, struct sockaddr* address, int* length) {
    sockaddr_storage storage;
    int available = sizeof(storage);
    if (RecallTarget(socket, reinterpret_cast<sockaddr*>(&storage), &available)) {
        if (address != nullptr && length != nullptr && *length >= available) {
            memcpy(address, &storage, available);
            *length = available;
            return 0;
        }
        if (length != nullptr) {
            *length = available;
        }
        WSASetLastError(WSAEFAULT);
        return SOCKET_ERROR;
    }
    return g_realGetPeerName(socket, address, length);
}

int WSAAPI HookCloseSocket(SOCKET socket) {
    ForgetTarget(socket);
    ForgetSocketMode(socket);
    ForgetCompletionPort(socket);
    return g_realCloseSocket(socket);
}

HANDLE WINAPI HookCreateIoCompletionPort(
    HANDLE file,
    HANDLE existingPort,
    ULONG_PTR completionKey,
    DWORD concurrentThreads) {
    if (g_realCreateIoCompletionPort == nullptr) {
        SetLastError(ERROR_PROC_NOT_FOUND);
        return nullptr;
    }
    HANDLE result = g_realCreateIoCompletionPort(
        file, existingPort, completionKey, concurrentThreads);
    if (result != nullptr && file != INVALID_HANDLE_VALUE) {
        RememberCompletionPort(
            reinterpret_cast<SOCKET>(file), result, completionKey);
    }
    return result;
}

int WSAAPI HookSendTo(SOCKET socket, const char* buffer, int length, int flags,
                      const struct sockaddr* to, int toLength) {
    __try {
        if (g_config.blockQUIC && to != nullptr && PortOf(to) == 443) {
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return g_realSendTo(socket, buffer, length, flags, to, toLength);
}

int WSAAPI HookWSASendTo(SOCKET socket, LPWSABUF buffers, DWORD bufferCount, LPDWORD sent,
                         DWORD flags, const struct sockaddr* to, int toLength,
                         LPWSAOVERLAPPED overlapped, LPWSAOVERLAPPED_COMPLETION_ROUTINE completion) {
    __try {
        if (g_config.blockQUIC && to != nullptr && PortOf(to) == 443) {
            WSASetLastError(WSAECONNREFUSED);
            return SOCKET_ERROR;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    return g_realWSASendTo(socket, buffers, bufferCount, sent, flags, to, toLength, overlapped, completion);
}

bool SendConnectPayload(SOCKET socket, PVOID buffer, DWORD length, DWORD* sent) {
    if (sent == nullptr) {
        return false;
    }
    *sent = 0;
    if (length == 0) {
        return true;
    }
    if (buffer == nullptr) {
        return false;
    }
    const char* bytes = static_cast<const char*>(buffer);
    DWORD offset = 0;
    const DWORD deadline = GetTickCount() + kTunnelTimeoutMs;
    while (offset < length) {
        DWORD remaining = length - offset;
        int chunk = remaining > static_cast<DWORD>(0x7fffffff)
            ? 0x7fffffff
            : static_cast<int>(remaining);
        int written = send(socket, bytes + offset, chunk, 0);
        if (written > 0) {
            offset += static_cast<DWORD>(written);
            continue;
        }
        int error = WSAGetLastError();
        if (error != WSAEWOULDBLOCK) {
            Log("tunnel: initial send failed (%d)", error);
            return false;
        }
        if (GetTickCount() > deadline) {
            Log("tunnel: initial send timed out");
            return false;
        }
        WaitWritable(socket, 200);
    }
    *sent = offset;
    return true;
}

// Last-resort fail-open path for an IOCP that was associated before the hook
// loaded. Re-resolve the fake destination so passing through cannot leak an
// RFC 2544 placeholder address to the real network stack.
bool ResolveRealConnectAddress(
    const sockaddr* address,
    int length,
    sockaddr_storage* storage,
    int* resolvedLength) {
    if (address == nullptr || storage == nullptr || resolvedLength == nullptr) {
        Log("fallback: destination is unavailable");
        return false;
    }
    if (!IsFakeAddress(address)) {
        if (address->sa_family == AF_INET) {
            uint32_t ip = ntohl(reinterpret_cast<const sockaddr_in*>(address)->sin_addr.s_addr);
            Log("fallback: destination is not mapped (%u.%u.%u.%u)",
                (ip >> 24) & 0xff, (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff);
        } else {
            Log("fallback: destination family=%d is not mapped", address->sa_family);
        }
        return false;
    }
    uint32_t fake = FakeAddressValue(address);
    std::wstring name;
    if (!LookupFake(fake, &name) || name.empty()) {
        Log("fallback: fake address %u has no hostname", fake);
        return false;
    }
    wchar_t service[16];
    _snwprintf_s(service, _TRUNCATE, L"%hu", PortOf(address));
    ADDRINFOW hints{};
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_protocol = IPPROTO_TCP;
    PADDRINFOW result = nullptr;
    if (g_realGetAddrInfoW == nullptr ||
        g_realGetAddrInfoW(name.c_str(), service, &hints, &result) != 0 ||
        result == nullptr) {
        Log("fallback: cannot re-resolve %ls", name.c_str());
        return false;
    }
    bool resolved = false;
    for (const ADDRINFOW* item = result; item != nullptr; item = item->ai_next) {
        if (item->ai_addr == nullptr ||
            item->ai_addrlen > sizeof(*storage) ||
            item->ai_family != AF_INET) {
            continue;
        }
        if (address->sa_family == AF_INET6) {
            const auto* resolvedV4 = reinterpret_cast<const sockaddr_in*>(item->ai_addr);
            auto* mappedV6 = reinterpret_cast<sockaddr_in6*>(storage);
            mappedV6->sin6_family = AF_INET6;
            mappedV6->sin6_port = resolvedV4->sin_port;
            mappedV6->sin6_addr.u.Byte[10] = 0xff;
            mappedV6->sin6_addr.u.Byte[11] = 0xff;
            memcpy(mappedV6->sin6_addr.u.Byte + 12, &resolvedV4->sin_addr, 4);
            *resolvedLength = static_cast<int>(sizeof(sockaddr_in6));
        } else {
            memcpy(storage, item->ai_addr, item->ai_addrlen);
            *resolvedLength = static_cast<int>(item->ai_addrlen);
        }
        resolved = true;
        break;
    }
    FreeAddrInfoW(result);
    if (resolved) {
        Log("fallback: re-resolved %ls:%ls", name.c_str(), service);
    }
    (void)length;
    return resolved;
}

// Completes redirected ConnectEx calls through the caller's original I/O path.
// Event-based overlapped callers are completed synchronously; IOCP callers get
// WSA_IO_PENDING and a queued completion carrying the exact OVERLAPPED pointer,
// completion key, and byte count expected by WSAGetOverlappedResult.
BOOL PASCAL HookConnectEx(SOCKET socket, const struct sockaddr* address, int length,
                          PVOID sendBuffer, DWORD sendLength, LPDWORD sent,
                          LPWSAOVERLAPPED overlapped) {
    Log("hook: ConnectEx entry port=%hu event=%d", address == nullptr ? 0 : PortOf(address), (overlapped != nullptr && overlapped->hEvent != nullptr) ? 1 : 0);
    BOOL localProxyResult = FALSE;
    if (TryForwardLocalProxyConnectEx(
            socket, address, sendBuffer, sendLength, sent, overlapped, &localProxyResult)) {
        return localProxyResult;
    }
    if (overlapped == nullptr) {
        return g_realConnectEx(socket, address, length, sendBuffer, sendLength, sent, overlapped);
    }
    HANDLE completionPort = nullptr;
    ULONG_PTR completionKey = 0;
    bool hasCompletionPort = RecallCompletionPort(socket, &completionPort, &completionKey);
    if (overlapped->hEvent == nullptr && !hasCompletionPort) {
        sockaddr_storage realAddress{};
        int realAddressLength = 0;
        if (ResolveRealConnectAddress(address, length, &realAddress, &realAddressLength)) {
            Log("hook: ConnectEx IOCP was registered before the hook; using real destination");
            return g_realConnectEx(
                socket,
                reinterpret_cast<const sockaddr*>(&realAddress),
                realAddressLength,
                sendBuffer,
                sendLength,
                sent,
                overlapped);
        }
        Log("hook: ConnectEx has neither an event nor a completion port; passing through");
        return g_realConnectEx(socket, address, length, sendBuffer, sendLength, sent, overlapped);
    }
    Log("hook: ConnectEx port=%hu", address == nullptr ? 0 : PortOf(address));
    bool redirected = false;
    bool established = SafeTryRedirect(socket, address, length, &redirected);
    if (established) {
        DWORD bytesSent = 0;
        if (!SendConnectPayload(socket, sendBuffer, sendLength, &bytesSent)) {
            WSASetLastError(WSAECONNABORTED);
            return FALSE;
        }
        if (sent != nullptr) {
            *sent = hasCompletionPort ? 0 : bytesSent;
        }
        overlapped->Internal = 0;
        overlapped->InternalHigh = bytesSent;
        if (overlapped->hEvent != nullptr) {
            SetEvent(overlapped->hEvent);
        }
        if (hasCompletionPort) {
            if (!PostQueuedCompletionStatus(
                    completionPort,
                    bytesSent,
                    completionKey,
                    overlapped)) {
                Log("hook: ConnectEx completion post failed (%lu)", GetLastError());
                WSASetLastError(WSAECONNABORTED);
                return FALSE;
            }
            Log("hook: ConnectEx redirected through IOCP");
            WSASetLastError(WSA_IO_PENDING);
            return FALSE;
        }
        Log("hook: ConnectEx redirected");
        return TRUE;
    }
    if (redirected) {
        WSASetLastError(WSAECONNREFUSED);
        return FALSE;
    }
    sockaddr_storage realAddress{};
    int realAddressLength = 0;
    if (ResolveRealConnectAddress(address, length, &realAddress, &realAddressLength)) {
        Log("hook: ConnectEx guard unavailable; using real destination");
        return g_realConnectEx(
            socket,
            reinterpret_cast<const sockaddr*>(&realAddress),
            realAddressLength,
            sendBuffer,
            sendLength,
            sent,
            overlapped);
    }
    return g_realConnectEx(socket, address, length, sendBuffer, sendLength, sent, overlapped);
}

// ConnectEx is exported by address only, through the Winsock extension
// function pointer, so resolve it with WSAIoctl instead of GetProcAddress.
PVOID ResolveConnectEx() {
    SOCKET probe = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0, WSA_FLAG_OVERLAPPED);
    if (probe == INVALID_SOCKET) {
        return nullptr;
    }
    GUID identifier = WSAID_CONNECTEX;
    LPFN_CONNECTEX function = nullptr;
    DWORD bytes = 0;
    int result = WSAIoctl(probe, SIO_GET_EXTENSION_FUNCTION_POINTER, &identifier, sizeof(identifier),
                          &function, sizeof(function), &bytes, nullptr, nullptr);
    closesocket(probe);
    if (result != 0 || function == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<PVOID>(function);
}

// ------------------------------------------------------------------ install ---

LONG AttachHooks() {
    PVOID connect = reinterpret_cast<PVOID>(GetProcAddress(GetModuleHandleW(L"ws2_32.dll"), "connect"));
    PVOID wsaConnect = reinterpret_cast<PVOID>(GetProcAddress(GetModuleHandleW(L"ws2_32.dll"), "WSAConnect"));
    PVOID getAddrInfoW = reinterpret_cast<PVOID>(GetProcAddress(GetModuleHandleW(L"ws2_32.dll"), "GetAddrInfoW"));
    PVOID getAddrInfoExW = reinterpret_cast<PVOID>(GetProcAddress(GetModuleHandleW(L"ws2_32.dll"), "GetAddrInfoExW"));
    PVOID getAddrInfoA = reinterpret_cast<PVOID>(GetProcAddress(GetModuleHandleW(L"ws2_32.dll"), "getaddrinfo"));
    PVOID getPeerName = reinterpret_cast<PVOID>(GetProcAddress(GetModuleHandleW(L"ws2_32.dll"), "getpeername"));
    PVOID closeSocket = reinterpret_cast<PVOID>(GetProcAddress(GetModuleHandleW(L"ws2_32.dll"), "closesocket"));
    PVOID ioctlSocket = reinterpret_cast<PVOID>(GetProcAddress(GetModuleHandleW(L"ws2_32.dll"), "ioctlsocket"));
    PVOID sendTo = reinterpret_cast<PVOID>(GetProcAddress(GetModuleHandleW(L"ws2_32.dll"), "sendto"));
    PVOID wsaSendTo = reinterpret_cast<PVOID>(GetProcAddress(GetModuleHandleW(L"ws2_32.dll"), "WSASendTo"));
    PVOID connectEx = ResolveConnectEx();
    if (connectEx == nullptr) {
        connectEx = reinterpret_cast<PVOID>(GetProcAddress(GetModuleHandleW(L"mswsock.dll"), "ConnectEx"));
    }
    PVOID createProcessW = reinterpret_cast<PVOID>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CreateProcessW"));
    // Chromium's sandbox creates restricted-token children through advapi32.
    HMODULE advapi = LoadLibraryW(L"advapi32.dll");
    PVOID createProcessAsUserW = advapi != nullptr
        ? reinterpret_cast<PVOID>(GetProcAddress(advapi, "CreateProcessAsUserW"))
        : nullptr;
    PVOID createProcessWithTokenW = advapi != nullptr
        ? reinterpret_cast<PVOID>(GetProcAddress(advapi, "CreateProcessWithTokenW"))
        : nullptr;
    PVOID createIoCompletionPort = reinterpret_cast<PVOID>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CreateIoCompletionPort"));


    if (connect == nullptr) {
        Log("install: ws2_32!connect missing");
        return ERROR_PROC_NOT_FOUND;
    }
    g_realConnect = reinterpret_cast<decltype(g_realConnect)>(connect);
    g_realWSAConnect = reinterpret_cast<decltype(g_realWSAConnect)>(wsaConnect);
    g_realGetAddrInfoW = reinterpret_cast<decltype(g_realGetAddrInfoW)>(getAddrInfoW);
    g_realGetAddrInfoExW = reinterpret_cast<decltype(g_realGetAddrInfoExW)>(getAddrInfoExW);
    g_realGetAddrInfoA = reinterpret_cast<decltype(g_realGetAddrInfoA)>(getAddrInfoA);
    g_realGetPeerName = reinterpret_cast<decltype(g_realGetPeerName)>(getPeerName);
    g_realCloseSocket = reinterpret_cast<decltype(g_realCloseSocket)>(closeSocket);
    g_realIoctlSocket = reinterpret_cast<decltype(g_realIoctlSocket)>(ioctlSocket);
    g_realSendTo = reinterpret_cast<decltype(g_realSendTo)>(sendTo);
    g_realWSASendTo = reinterpret_cast<decltype(g_realWSASendTo)>(wsaSendTo);
    g_realConnectEx = reinterpret_cast<decltype(g_realConnectEx)>(connectEx);
    g_realCreateProcessW = reinterpret_cast<decltype(g_realCreateProcessW)>(createProcessW);
    g_realCreateProcessAsUserW = reinterpret_cast<decltype(g_realCreateProcessAsUserW)>(createProcessAsUserW);
    g_realCreateProcessWithTokenW = reinterpret_cast<decltype(g_realCreateProcessWithTokenW)>(createProcessWithTokenW);
    g_realCreateIoCompletionPort = reinterpret_cast<decltype(g_realCreateIoCompletionPort)>(createIoCompletionPort);
    Log("install: stage resolve (connect=%p wsaconnect=%p)", g_realConnect, g_realWSAConnect);
    LONG error = DetourTransactionBegin();
    Log("install: stage transaction-begin (%ld)", error);
    if (error != NO_ERROR) {
        Log("install: DetourTransactionBegin failed (%ld)", error);
        return error;
    }
    Log("install: stage attach connect");
    error = DetourAttach(&(PVOID&)g_realConnect, HookConnect);
    Log("install: stage attach connect done (%ld)", error);
    if (error != NO_ERROR) {
        Log("install: attach connect failed (%ld)", error);
        DetourTransactionAbort();
        return error;
    }
    DetourAttach(&(PVOID&)g_realWSAConnect, HookWSAConnect);
    if (getAddrInfoW != nullptr) {
        DetourAttach(&(PVOID&)g_realGetAddrInfoW, HookGetAddrInfoW);
    }
    if (getAddrInfoExW != nullptr) {
        DetourAttach(&(PVOID&)g_realGetAddrInfoExW, HookGetAddrInfoExW);
    }
    if (getAddrInfoA != nullptr) {
        DetourAttach(&(PVOID&)g_realGetAddrInfoA, HookGetAddrInfoA);
    }
    if (closeSocket != nullptr) {
        DetourAttach(&(PVOID&)g_realCloseSocket, HookCloseSocket);
    }
    if (ioctlSocket != nullptr) {
        LONG attachError = DetourAttach(&(PVOID&)g_realIoctlSocket, HookIoctlSocket);
        Log("install: ioctlsocket attach=%ld", attachError);
    }
    if (getPeerName != nullptr) {
        DetourAttach(&(PVOID&)g_realGetPeerName, HookGetPeerName);
    }
    if (sendTo != nullptr) {
        DetourAttach(&(PVOID&)g_realSendTo, HookSendTo);
    }
    if (wsaSendTo != nullptr) {
        DetourAttach(&(PVOID&)g_realWSASendTo, HookWSASendTo);
    }
    if (connectEx != nullptr) {
        LONG attachError = DetourAttach(&(PVOID&)g_realConnectEx, HookConnectEx);
        Log("install: connectex attach=%ld", attachError);
    } else {
        Log("install: connectex missing");
    }
    if (createIoCompletionPort != nullptr) {
        LONG attachError = DetourAttach(&(PVOID&)g_realCreateIoCompletionPort, HookCreateIoCompletionPort);
        Log("install: createiocompletionport attach=%ld", attachError);
    } else {
        Log("install: createiocompletionport missing");
    }
    if (createProcessW != nullptr) {
        LONG attachError = DetourAttach(&(PVOID&)g_realCreateProcessW, HookCreateProcessW);
        Log("install: createprocess attach=%ld", attachError);
    } else {
        Log("install: createprocess missing");
    }
    if (createProcessAsUserW != nullptr) {
        LONG attachError = DetourAttach(&(PVOID&)g_realCreateProcessAsUserW, HookCreateProcessAsUserW);
        Log("install: createprocessasuser attach=%ld", attachError);
    } else {
        Log("install: createprocessasuser missing");
    }
    if (createProcessWithTokenW != nullptr) {
        LONG attachError = DetourAttach(&(PVOID&)g_realCreateProcessWithTokenW, HookCreateProcessWithTokenW);
        Log("install: createprocesstoken attach=%ld", attachError);
    } else {
        Log("install: createprocesstoken missing");
    }

    Log("install: stage commit");
    error = DetourTransactionCommit();
    Log("install: stage commit done (%ld)", error);
    if (error != NO_ERROR) {
        Log("install: commit failed (%ld)", error);
        return error;
    }
    Log("install: hooks attached (connect=%p wsaconnect=%p dnsw=%p)", connect, wsaConnect, getAddrInfoW);
    return NO_ERROR;
}

DWORD WINAPI InstallThread(LPVOID) {
    // The parent keeps a creation-time child suspended until this thread signals
    // the ready event. Do not delay here: Chromium can issue its first network
    // request immediately after ResumeThread, which used to race a fixed 300 ms
    // installation delay and silently bypass the proxy.
    if (LoadLibraryW(L"ws2_32.dll") == nullptr) {
        Log("install: ws2_32 load failed (%lu)", GetLastError());
        return 1;
    }
    // Make sure Winsock is initialised inside the target before hooking; some
    // processes delay it, and calling our hooks without WSAStartup would fail in
    // surprising ways.
    WSADATA data;
    WSAStartup(MAKEWORD(2, 2), &data);

    HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    if (kernel != nullptr) {
        g_isWow64Process2 = reinterpret_cast<AG_IS_WOW64_PROCESS2>(GetProcAddress(kernel, "IsWow64Process2"));
    }

    wchar_t processPath[MAX_PATH * 2];
    DWORD pathLength = GetModuleFileNameW(nullptr, processPath, ARRAYSIZE(processPath));
    if (pathLength > 0 && pathLength < ARRAYSIZE(processPath)) {
        g_processPath.assign(processPath, pathLength);
        size_t slash = g_processPath.find_last_of(L"\\/");
        std::wstring image = slash == std::wstring::npos ? g_processPath : g_processPath.substr(slash + 1);
        size_t dot = image.find_last_of(L'.');
        if (dot != std::wstring::npos) {
            image = image.substr(0, dot);
        }
        g_processName = image;
    }

    AcquireSRWLockExclusive(&g_lock);
    LoadConfigLocked();
    ReleaseSRWLockExclusive(&g_lock);
    Config config = SnapshotConfig();
    ApplyTrustEnvironment(config);
    LONG error = AttachHooks();
    if (error == NO_ERROR) {
        // The parent defers the code-integrity policy while this process is
        // created; re-apply it now that the hook DLL is resident and patched.
        RestoreDeferredCig();
        wchar_t eventName[128];
        _snwprintf_s(eventName, _TRUNCATE, L"Local\\AgenticGuardHookReady-%lu", GetCurrentProcessId());
        // Keep the handle open for the lifetime of the process: the named event is
        // how steer observes readiness, and closing the last handle would destroy
        // the object immediately.
        if (g_readyEvent == nullptr) {
            g_readyEvent = CreateEventW(nullptr, TRUE, TRUE, eventName);
        }
        if (!config.enabled) {
            Log("install: hooks attached but config disabled; passing through");
        }
    }
    return static_cast<DWORD>(error);
}

}  // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        HMODULE pinned = nullptr;
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                           reinterpret_cast<LPCWSTR>(&DllMain), &pinned);
        g_module = pinned;

        wchar_t mutexName[128];
        _snwprintf_s(mutexName, _TRUNCATE, L"Local\\AgenticGuardHookInstall-%lu", GetCurrentProcessId());
        HANDLE mutex = CreateMutexW(nullptr, FALSE, mutexName);
        if (mutex != nullptr && GetLastError() == ERROR_ALREADY_EXISTS) {
            CloseHandle(mutex);
            return TRUE;  // already injected
        }

        // DllMain must not touch the registry, the CRT or any other DLL: the
        // loader lock is held here and a lazy CRT/registry load would deadlock
        // the injecting thread (this is what ProxyLane avoids by doing all work
        // on a worker). Only CreateThread is performed here.
        HANDLE thread = CreateThread(nullptr, 0, InstallThread, nullptr, 0, nullptr);
        if (thread != nullptr) {
            CloseHandle(thread);
        }
    }
    return TRUE;
}
