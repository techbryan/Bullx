// host used by build_bind_test.bat: stands in for the program the victim
// double-clicks, so the test can prove the binder still runs the host's own
// entry point after the stub has fired.
#include <windows.h>
#include <stdio.h>

int main(void) {
    char dir[MAX_PATH], path[MAX_PATH];
    if (!GetTempPathA(MAX_PATH, dir)) return 1;
    if (!snprintf(path, MAX_PATH, "%shost_ran.txt", dir)) return 1;

    HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 1;
    DWORD written = 0;
    WriteFile(h, "HOST_RAN", 8, &written, NULL);
    CloseHandle(h);
    return written == 8 ? 0 : 1;
}
