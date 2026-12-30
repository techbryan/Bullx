// standalone proof for src/stub.c: loads the flat blob RWX (as a binder's
// injected section would be), patches params, runs it. Three checks:
//   phase 1  arbitrary bytes -> exact drop + host entry called
//   phase 2  a real exe      -> dropped file is actually spawned
//   phase 3  bad magic       -> refuses everything
// Build: see build_stub_test.bat
#include "../src/blob_marker.h"
#include "../src/stub_blob.h"

#include <windows.h>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// mirror of the blob's struct — must match src/stub.c exactly or the patch
// lands on the wrong bytes
struct params {
    unsigned long long magic;
    unsigned long long payload_rva;
    unsigned long long oep_rva;
    unsigned payload_size;
    unsigned hash[6];
};

static_assert(sizeof(params) == 56, "params layout drifted from stub.c");

static volatile int g_host_called = 0;

static int host_entry(void) {
    g_host_called = 1;
    return 0x5A5A;
}

// same ror13+add the stub uses
static unsigned hash_name(const char* s) {
    unsigned h = 0;
    for (const char* p = s; *p; ++p) {
        h = (h >> 13) | (h << 19);
        h += (unsigned char)*p;
    }
    return h;
}

static const char* kNames[6] = {"GetTempPathA", "GetTempFileNameA", "CreateFileA",
                                "WriteFile",    "CloseHandle",      "CreateProcessA"};

static std::vector<std::string> list_temp(const char* pattern) {
    char dir[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    std::string spec = std::string(dir) + pattern;
    std::vector<std::string> out;
    WIN32_FIND_DATAA fd{};
    HANDLE h = FindFirstFileA(spec.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return out;
    do {
        out.push_back(std::string(dir) + fd.cFileName);
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return out;
}

// returns new bst*.tmp paths that appeared during fn()
template <class Fn>
static std::vector<std::string> during_temp(const char* pattern, Fn fn) {
    auto before = list_temp(pattern);
    fn();
    std::vector<std::string> fresh;
    for (auto& p : list_temp(pattern)) {
        bool was_there = false;
        for (auto& b : before)
            if (_stricmp(b.c_str(), p.c_str()) == 0) was_there = true;
        if (!was_there) fresh.push_back(p);
    }
    return fresh;
}

static std::string temp_file(const char* name) {
    char dir[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    return std::string(dir) + name;
}

static bool read_all(const std::string& path, std::string& out) {
    HANDLE h = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    char buf[4096];
    DWORD got = 0;
    out.clear();
    while (ReadFile(h, buf, sizeof buf, &got, nullptr) && got) out.append(buf, got);
    CloseHandle(h);
    return true;
}

// alloc the blob, patch it for this payload, run it, tear it down
static int run_stub(const void* payload, unsigned size) {
    void* mem = VirtualAlloc(nullptr, kStubSize, MEM_COMMIT | MEM_RESERVE,
                             PAGE_EXECUTE_READWRITE);
    if (!mem) return -1;
    memcpy(mem, kStubBlob, kStubSize);

    auto* base = (unsigned char*)GetModuleHandleA(nullptr);
    auto* P = (params*)((unsigned char*)mem + kStubParamsOff);
    P->magic = 0x42554C4C58535442ULL;
    P->payload_rva = (unsigned long long)((const unsigned char*)payload - base);
    P->oep_rva = (unsigned long long)((unsigned char*)&host_entry - base);
    P->payload_size = size;
    for (int i = 0; i < 6; ++i) P->hash[i] = hash_name(kNames[i]);

    g_host_called = 0;
    int rc = ((int (*)(void))((unsigned char*)mem + kStubEntryOff))();
    VirtualFree(mem, 0, MEM_RELEASE);
    return rc;
}

int main() {
    static const char kPayload[] = "STUB_DROP_OK_12345";
    int fails = 0;

    // phase 1 — bytes land intact, host entry runs
    {
        std::string dropped;
        int rc = -1;
        auto fresh = during_temp("bst*.tmp", [&] {
            rc = run_stub(kPayload, (unsigned)sizeof kPayload);
        });
        if (g_host_called != 1 || rc != 0x5A5A) {
            printf("FAIL p1 host entry: called=%d rc=0x%X (want 1 / 0x5A5A)\n", g_host_called,
                   rc);
            ++fails;
        } else {
            printf("ok   p1 host entry called, rc=0x%X\n", rc);
        }
        if (fresh.size() != 1) {
            printf("FAIL p1 expected 1 new temp file, got %zu\n", fresh.size());
            ++fails;
        } else if (!read_all(fresh[0], dropped) || dropped.size() != sizeof kPayload ||
                   memcmp(dropped.data(), kPayload, sizeof kPayload) != 0) {
            printf("FAIL p1 payload mismatch: %zu bytes \"%s\"\n", dropped.size(),
                   dropped.c_str());
            ++fails;
        } else {
            printf("ok   p1 dropped %zu bytes intact\n", dropped.size());
        }
        for (auto& p : fresh) DeleteFileA(p.c_str());
    }

    // phase 2 — the dropped file is a real exe and actually runs
    {
        auto marker = temp_file("stub_spawned.txt");
        DeleteFileA(marker.c_str());
        std::string content;
        int rc = -1;
        auto fresh = during_temp("bst*.tmp", [&] {
            rc = run_stub(kMarker, kMarkerSize);
        });
        // marker creates then writes; retry until the content is complete
        for (int i = 0; i < 100 && content != "SPAWNED"; ++i) {
            read_all(marker, content);
            Sleep(20);
        }
        if (rc != 0x5A5A || g_host_called != 1) {
            printf("FAIL p2 host entry after spawn: rc=0x%X called=%d\n", rc, g_host_called);
            ++fails;
        } else if (content != "SPAWNED") {
            printf("FAIL p2 child never wrote marker (\"%s\"), temp files=%zu\n",
                   content.c_str(), fresh.size());
            ++fails;
        } else {
            printf("ok   p2 dropped exe spawned, child wrote marker\n");
        }
        for (auto& p : fresh) DeleteFileA(p.c_str());
        DeleteFileA(marker.c_str());
    }

    // phase 3 — wrong magic must refuse to do anything
    {
        void* mem = VirtualAlloc(nullptr, kStubSize, MEM_COMMIT | MEM_RESERVE,
                                 PAGE_EXECUTE_READWRITE);
        memcpy(mem, kStubBlob, kStubSize);
        memset((unsigned char*)mem + kStubParamsOff, 0, sizeof(params));
        g_host_called = 0;
        int rc = ((int (*)(void))((unsigned char*)mem + kStubEntryOff))();
        VirtualFree(mem, 0, MEM_RELEASE);
        if (g_host_called != 0 || rc != 0) {
            printf("FAIL p3 bad magic not refused: called=%d rc=%d\n", g_host_called, rc);
            ++fails;
        } else {
            printf("ok   p3 bad magic refused (no drop, no host call)\n");
        }
    }

    printf(fails ? "\nSTUB TEST: %d FAIL\n" : "\nSTUB TEST: PASS\n", fails);
    return fails ? 1 : 0;
}
