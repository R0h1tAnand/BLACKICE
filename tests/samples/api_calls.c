/* Harmless calls for checking guest/tracer.c: it only touches a child copy of itself, which
 * never runs the bytes written to it, and one value under HKCU\Software\BlackIceTest. */
#include <windows.h>

static DWORD WINAPI worker(void *unused) {
    (void)unused;
    for (int i = 0; i < 20; i++) Sleep(1);
    return 0;
}

int main(int argc, char **argv) {
    STARTUPINFOA startup = {.cb = sizeof startup};
    PROCESS_INFORMATION child;
    HANDLE workers[4];
    HKEY key;
    char command[MAX_PATH + 8];

    if (argc > 1) {
        LoadLibraryA("child-was-here.dll");
        return 0;
    }
    BOOL debugged = IsDebuggerPresent(); /* true under Wine, false on Windows */
    for (int i = 0; i < 4; i++) workers[i] = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    WaitForMultipleObjects(4, workers, TRUE, INFINITE);
    if (!RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\BlackIceTest", 0, NULL, 0, KEY_SET_VALUE,
                         NULL, &key, NULL)) {
        RegSetValueExA(key, "say \"hi\"", 0, REG_SZ, (const BYTE *)"ok", 3);
        RegCloseKey(key);
    }
    wsprintfA(command, "\"%s\" child", argv[0]);
    if (!CreateProcessA(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child)) return 1;
    void *remote = VirtualAllocEx(child.hProcess, NULL, 16, MEM_COMMIT, PAGE_READWRITE);
    WriteProcessMemory(child.hProcess, remote, "BLACKICE", 8, NULL);
    WaitForSingleObject(child.hProcess, 10000);
    return debugged ? 43 : 42;
}
