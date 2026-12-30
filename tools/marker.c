// payload used by tools/stub_test.cpp phase 2: drops a marker file so the
// test can prove CreateProcessA actually ran the file the stub wrote.
#include <windows.h>
#include <stdio.h>

int main(void) {
    char dir[MAX_PATH], path[MAX_PATH];
    if (!GetTempPathA(MAX_PATH, dir)) return 1;
    if (!snprintf(path, MAX_PATH, "%sstub_spawned.txt", dir)) return 1;

    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 1;
    DWORD written = 0;
    WriteFile(h, "SPAWNED", 7, &written, NULL);
    CloseHandle(h);
    return written == 7 ? 0 : 1;
}
