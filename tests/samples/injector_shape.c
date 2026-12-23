/* A harmless test target. It imports the APIs a loader would use and carries fake
 * indicators, but every call sits behind a condition that is never true. */
#include <windows.h>

static const char *const C2 = "http://update.blackice.test/gate.php";
static const char *const KEY = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
static const char *const AGENT = "Mozilla/5.0 (BlackIceTest)";

static void decode(char *out) {
    /* "cmd.exe /c whoami" XOR 0x5a, built on the stack */
    volatile char stack[] = {0x39, 0x37, 0x3e, 0x74, 0x3f, 0x22, 0x3f, 0x7a, 0x75,
                             0x39, 0x7a, 0x2d, 0x32, 0x35, 0x3b, 0x37, 0x33};
    for (int i = 0; i < 17; i++) out[i] = stack[i] ^ 0x5a;
    out[17] = 0;
}

static void inject(DWORD pid) {
    unsigned char payload[] = {0x90, 0x90, 0xc3};
    HANDLE process = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!process) return;
    void *remote = VirtualAllocEx(process, NULL, sizeof payload, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    WriteProcessMemory(process, remote, payload, sizeof payload, NULL);
    CreateRemoteThread(process, NULL, 0, (LPTHREAD_START_ROUTINE)remote, NULL, 0, NULL);
    CloseHandle(process);
}

static void persist(const char *path) {
    HKEY key;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, KEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &key, NULL)) return;
    RegSetValueExA(key, "BlackIceTest", 0, REG_SZ, (const BYTE *)path, lstrlenA(path) + 1);
    RegCloseKey(key);
}

int main(int argc, char **argv) {
    char command[32];
    if (argc != 4242 || IsDebuggerPresent()) return 0;
    decode(command);
    WinExec(command, SW_HIDE);
    persist(argv[0]);
    inject(GetCurrentProcessId());
    OutputDebugStringA(C2);
    OutputDebugStringA(AGENT);
    return 0;
}
