/* Logs selected Windows API calls of a program and its children, as JSON lines.
 *
 *   tracer.exe OUT.jsonl SECONDS PROGRAM [ARGUMENTS...]
 *
 * It RUNS the program, so use it only inside a disposable analysis guest.
 * It is a debugger: a breakpoint sits on the first byte of each API, and the arguments are read
 * when it is hit. Calls made by Windows' own DLLs are left out. Programs can detect
 * all this. Build one copy per architecture, because a debugger reads the registers of its own kind:
 *
 *   x86_64-w64-mingw32-gcc -O2 -s -municode tracer.c -o tracer64.exe
 *   i686-w64-mingw32-gcc   -O2 -s -municode tracer.c -o tracer32.exe
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#define MAX_PROCESSES 64
#define MAX_THREADS 2048
#define MAX_POINTS 512
#define MAX_CALLS 100000
/* A breakpoint is removed after this many hits, so a busy loop cannot stall the run. */
#define MAX_HITS 500
#define MAX_SEEN 20000
#define MAX_MODULES 512
#define MAX_TEXT 256
#define BYTES 48

#ifdef _WIN64
#define IP Rip
#define SP Rsp
#else
#define IP Eip
#define SP Esp
#endif

/* Argument types: a ANSI string, w wide string, d data whose length is the next argument,
 * P process handle, u 32-bit number, f 32-bit flags, x pointer or handle, - skip. */
typedef struct {
    const char *module, *name, *arguments;
} Api;

static const Api APIS[] = {
    {"kernel32", "OpenProcess", "access:f -:- pid:u"},
    {"kernel32", "VirtualAllocEx", "process:P address:x size:u type:f protect:f"},
    {"kernel32", "VirtualProtectEx", "process:P address:x size:u protect:f"},
    {"kernel32", "VirtualProtect", "address:x size:u protect:f"},
    {"kernel32", "WriteProcessMemory", "process:P address:x data:d size:u"},
    {"kernel32", "ReadProcessMemory", "process:P address:x -:- size:u"},
    {"kernel32", "CreateRemoteThread", "process:P -:- -:- start:x parameter:x"},
    {"kernel32", "CreateRemoteThreadEx", "process:P -:- -:- start:x parameter:x"},
    {"kernel32", "QueueUserAPC", "function:x thread:x parameter:x"},
    {"kernel32", "SetThreadContext", "thread:x"},
    {"kernel32", "CreateToolhelp32Snapshot", "flags:f pid:u"},
    {"kernel32", "CreateProcessA", "application:a command:a"},
    {"kernel32", "CreateProcessW", "application:w command:w"},
    {"kernel32", "WinExec", "command:a show:u"},
    {"kernel32", "LoadLibraryA", "name:a"},
    {"kernel32", "LoadLibraryW", "name:w"},
    {"kernel32", "GetProcAddress", "module:x name:a"},
    {"kernel32", "CreateFileA", "path:a access:f"},
    {"kernel32", "CreateFileW", "path:w access:f"},
    {"kernel32", "DeleteFileA", "path:a"},
    {"kernel32", "DeleteFileW", "path:w"},
    {"kernel32", "CopyFileA", "from:a to:a"},
    {"kernel32", "CopyFileW", "from:w to:w"},
    {"kernel32", "MoveFileExA", "from:a to:a flags:f"},
    {"kernel32", "MoveFileExW", "from:w to:w flags:f"},
    {"kernel32", "CreateMutexA", "-:- -:- name:a"},
    {"kernel32", "CreateMutexW", "-:- -:- name:w"},
    {"kernel32", "IsDebuggerPresent", ""},
    {"kernel32", "CheckRemoteDebuggerPresent", "process:P"},
    {"kernel32", "Sleep", "milliseconds:u"},
    {"ntdll", "NtUnmapViewOfSection", "process:P address:x"},
    {"ntdll", "NtCreateThreadEx", "-:- access:f -:- process:P start:x parameter:x"},
    {"ntdll", "NtQueueApcThread", "thread:x function:x"},
    {"advapi32", "RegCreateKeyExA", "root:f key:a"},
    {"advapi32", "RegCreateKeyExW", "root:f key:w"},
    {"advapi32", "RegOpenKeyExA", "root:f key:a"},
    {"advapi32", "RegOpenKeyExW", "root:f key:w"},
    {"advapi32", "RegSetValueExA", "key:x name:a -:- type:u data:d size:u"},
    {"advapi32", "RegSetValueExW", "key:x name:w -:- type:u data:d size:u"},
    {"advapi32", "RegDeleteValueA", "key:x name:a"},
    {"advapi32", "RegDeleteValueW", "key:x name:w"},
    {"advapi32", "CreateServiceA", "-:- name:a display:a access:f type:f start:u -:- path:a"},
    {"advapi32", "CreateServiceW", "-:- name:w display:w access:f type:f start:u -:- path:w"},
    {"advapi32", "OpenServiceA", "-:- name:a"},
    {"advapi32", "OpenServiceW", "-:- name:w"},
    {"advapi32", "ControlService", "service:x control:u"},
    {"advapi32", "LookupPrivilegeValueA", "-:- name:a"},
    {"advapi32", "LookupPrivilegeValueW", "-:- name:w"},
    {"advapi32", "AdjustTokenPrivileges", "token:x"},
    {"advapi32", "CryptEncrypt", "key:x"},
    {"advapi32", "CryptDecrypt", "key:x"},
    {"bcrypt", "BCryptEncrypt", "key:x data:d size:u"},
    {"bcrypt", "BCryptDecrypt", "key:x data:d size:u"},
    {"crypt32", "CryptUnprotectData", ""},
    {"shell32", "ShellExecuteA", "-:- verb:a file:a parameters:a"},
    {"shell32", "ShellExecuteW", "-:- verb:w file:w parameters:w"},
    {"user32", "SetWindowsHookExA", "hook:u function:x module:x thread:u"},
    {"user32", "SetWindowsHookExW", "hook:u function:x module:x thread:u"},
    {"user32", "GetAsyncKeyState", "key:u"},
    {"wininet", "InternetOpenA", "agent:a"},
    {"wininet", "InternetOpenW", "agent:w"},
    {"wininet", "InternetOpenUrlA", "-:- url:a headers:a"},
    {"wininet", "InternetOpenUrlW", "-:- url:w headers:w"},
    {"wininet", "InternetConnectA", "-:- host:a port:u"},
    {"wininet", "InternetConnectW", "-:- host:w port:u"},
    {"wininet", "HttpOpenRequestA", "-:- verb:a path:a"},
    {"wininet", "HttpOpenRequestW", "-:- verb:w path:w"},
    {"wininet", "HttpSendRequestA", "-:- headers:a -:- body:d size:u"},
    {"wininet", "HttpSendRequestW", "-:- headers:w -:- body:d size:u"},
    {"winhttp", "WinHttpOpen", "agent:w"},
    {"winhttp", "WinHttpConnect", "-:- host:w port:u"},
    {"winhttp", "WinHttpOpenRequest", "-:- verb:w path:w"},
    {"urlmon", "URLDownloadToFileA", "-:- url:a path:a"},
    {"urlmon", "URLDownloadToFileW", "-:- url:w path:w"},
    {"ws2_32", "getaddrinfo", "host:a service:a"},
    {"ws2_32", "GetAddrInfoW", "host:w service:w"},
    {"ws2_32", "gethostbyname", "host:a"},
    {"ws2_32", "connect", "socket:x address:d size:u"},
    {"ws2_32", "send", "socket:x data:d size:u"},
};
#define API_COUNT (sizeof APIS / sizeof *APIS)

typedef struct {
    char module[64]; /* the DLL that really holds the code, after export forwarding */
    uintptr_t offset;
} Target;

typedef struct {
    uintptr_t address;
    BYTE original;
    unsigned api, hits, seen;
    BOOL set;
} Point;

typedef struct {
    uintptr_t base, end;
    BOOL system;
} Module;

typedef struct {
    DWORD id;
    HANDLE handle;
    uintptr_t base;
    DWORD size;
    BOOL started, stepping;
    char image[MAX_PATH * 3];
    Module modules[MAX_MODULES];
    unsigned count;
    Point points[MAX_POINTS];
} Process;

typedef struct {
    DWORD id, process;
    HANDLE handle;
    Point *stepping;
    BOOL held;
} Thread;

static Target targets[API_COUNT];
static Process *processes[MAX_PROCESSES];
static Thread threads[MAX_THREADS];
static unsigned calls;
static FILE *out;

static BOOL peek(Process *p, uintptr_t at, void *to, SIZE_T size) {
    SIZE_T done = 0;
    return ReadProcessMemory(p->handle, (void *)at, to, size, &done) && done == size;
}

static void poke(Process *p, uintptr_t at, BYTE value) {
    WriteProcessMemory(p->handle, (void *)at, &value, 1, NULL);
    FlushInstructionCache(p->handle, (void *)at, 1);
}

static Process *find_process(DWORD id) {
    for (int i = 0; i < MAX_PROCESSES; i++)
        if (processes[i] && processes[i]->id == id) return processes[i];
    return NULL;
}

static Thread *find_thread(DWORD id) {
    for (int i = 0; i < MAX_THREADS; i++)
        if (threads[i].id == id) return &threads[i];
    return NULL;
}

static void add_thread(DWORD process, DWORD id, HANDLE handle) {
    Thread *slot = find_thread(0);
    if (slot) *slot = (Thread){id, process, handle, NULL, FALSE};
}

/* `text` is UTF-8 or bytes; anything outside printable ASCII is written as \u00XX. */
static void quote(const char *text) {
    fputc('"', out);
    for (const unsigned char *c = (const unsigned char *)text; *c; c++) {
        if (*c == '"' || *c == '\\') fprintf(out, "\\%c", *c);
        else if (*c < 0x20) fprintf(out, "\\u%04x", *c);
        else fputc(*c, out);
    }
    fputc('"', out);
}

static void to_utf8(const wchar_t *wide, char *text, int size) {
    if (!WideCharToMultiByte(CP_UTF8, 0, wide, -1, text, size, NULL, NULL)) text[size - 1] = 0;
}

/* Strings are read a byte or character at a time near the end of a page. */
static void read_text(Process *p, uintptr_t at, BOOL wide, char *text, int size) {
    wchar_t buffer[MAX_TEXT + 1];
    int i = 0;
    text[0] = 0;
    if (at < 0x10000) { /* NULL, or an ordinal or atom */
        snprintf(text, size, at ? "#%u" : "NULL", (unsigned)at);
        return;
    }
    for (; i < MAX_TEXT; i++) {
        char narrow;
        if (wide) {
            if (!peek(p, at + i * 2, &buffer[i], 2)) break;
        } else {
            if (!peek(p, at + i, &narrow, 1)) break;
            if (!MultiByteToWideChar(CP_ACP, 0, &narrow, 1, &buffer[i], 1)) buffer[i] = L'?';
        }
        if (!buffer[i]) break;
    }
    buffer[i] = 0;
    to_utf8(buffer, text, size);
}

static void read_bytes(Process *p, uintptr_t at, uintptr_t length, char *text) {
    BYTE data[BYTES];
    SIZE_T size = length < BYTES ? length : BYTES;
    text[0] = 0;
    if (!at || !size || !peek(p, at, data, size)) return;
    for (SIZE_T i = 0; i < size; i++) sprintf(text + i * 2, "%02x", data[i]);
    if (length > size) strcat(text, "...");
}

static uintptr_t argument(Process *p, CONTEXT *c, unsigned index) {
    uintptr_t value = 0;
#ifdef _WIN64
    if (index < 4) return (uintptr_t[]){c->Rcx, c->Rdx, c->R8, c->R9}[index];
#endif
    peek(p, c->SP + (index + 1) * sizeof value, &value, sizeof value);
    return value;
}

static DWORD process_of(Process *p, uintptr_t handle) {
    HANDLE copy;
    DWORD id = 0;
    if (handle == (uintptr_t)-1) return p->id;
    if (DuplicateHandle(p->handle, (HANDLE)handle, GetCurrentProcess(), &copy, 0, FALSE,
                        DUPLICATE_SAME_ACCESS)) {
        id = GetProcessId(copy);
        CloseHandle(copy);
    }
    return id;
}

static BOOL from_windows(Process *p, uintptr_t caller) {
    for (int i = 0; i < MAX_MODULES; i++)
        if (caller >= p->modules[i].base && caller < p->modules[i].end) return p->modules[i].system;
    return FALSE; /* the program itself, or code it unpacked or was injected with */
}

static void log_call(Process *p, DWORD thread, const Api *api, CONTEXT *c, uintptr_t caller) {
    SYSTEMTIME t;
    char text[MAX_TEXT * 4 + 8], copy[160];
    unsigned index = 0;
    DWORD target = 0;

    GetSystemTime(&t);
    fprintf(out, "{\"time\":\"%04d-%02d-%02d %02d:%02d:%02d.%03d\",\"pid\":%lu,\"tid\":%lu,\"image\":",
            t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds, p->id, thread);
    quote(p->image);
    fprintf(out, ",\"api\":\"%s\"", api->name);
    if (caller >= p->base && caller < p->base + p->size)
        fprintf(out, ",\"offset\":%llu", (unsigned long long)(caller - p->base));
    fputs(",\"arguments\":{", out);
    strcpy(copy, api->arguments);
    BOOL first = TRUE;
    for (char *item = strtok(copy, " "); item; item = strtok(NULL, " "), index++) {
        char *type = strchr(item, ':');
        *type++ = 0;
        if (*type == '-') continue;
        uintptr_t value = argument(p, c, index);
        switch (*type) {
        case 'a': read_text(p, value, FALSE, text, sizeof text); break;
        case 'w': read_text(p, value, TRUE, text, sizeof text); break;
        case 'd': read_bytes(p, value, argument(p, c, index + 1) & 0xffffffff, text); break;
        case 'P': snprintf(text, sizeof text, "%lu", target = process_of(p, value)); break;
        case 'u': snprintf(text, sizeof text, "%llu", (unsigned long long)(value & 0xffffffff)); break;
        case 'f': snprintf(text, sizeof text, "0x%llx", (unsigned long long)(value & 0xffffffff)); break;
        default: snprintf(text, sizeof text, "0x%llx", (unsigned long long)value);
        }
        fprintf(out, "%s\"%s\":", first ? "" : ",", item);
        quote(text);
        first = FALSE;
    }
    fputc('}', out);
    if (target && target != p->id) fprintf(out, ",\"target\":%lu", target);
    fputs("}\n", out);
    fflush(out);
    calls++;
}

/* Where each API lives once the loader has followed forwarders. */
static void resolve(void) {
    for (unsigned i = 0; i < API_COUNT; i++) {
        HMODULE module = LoadLibraryA(APIS[i].module);
        void *address = module ? (void *)GetProcAddress(module, APIS[i].name) : NULL;
        char path[MAX_PATH];
        if (!address || !GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                            address, &module) ||
            !GetModuleFileNameA(module, path, sizeof path))
            continue;
        char *name = strrchr(path, '\\');
        lstrcpynA(targets[i].module, name ? name + 1 : path, sizeof targets[i].module);
        targets[i].offset = (uintptr_t)address - (uintptr_t)module;
    }
}

static BOOL headers(Process *p, uintptr_t base, IMAGE_NT_HEADERS *nt) {
    IMAGE_DOS_HEADER dos;
    return peek(p, base, &dos, sizeof dos) && dos.e_magic == IMAGE_DOS_SIGNATURE &&
           peek(p, base + dos.e_lfanew, nt, sizeof *nt) && nt->Signature == IMAGE_NT_SIGNATURE &&
           nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR_MAGIC;
}

/* Is this DLL part of Windows? Falls back to its name when the path is not available. */
static BOOL is_system(HANDLE file, const char *name) {
    wchar_t path[MAX_PATH * 2], folder[MAX_PATH];
    char folder_a[MAX_PATH], found[MAX_PATH];
    UINT length = GetWindowsDirectoryW(folder, MAX_PATH);
    DWORD got = file ? GetFinalPathNameByHandleW(file, path, MAX_PATH * 2, 0) : 0;
    if (got > 4 && got < MAX_PATH * 2)
        return !_wcsnicmp(path + 4, folder, length) && path[4 + length] == L'\\';
    return *name && !strpbrk(name, "\\/:") && GetSystemDirectoryA(folder_a, MAX_PATH) &&
           SearchPathA(folder_a, name, NULL, sizeof found, found, NULL);
}

static void add_module(Process *p, uintptr_t base, DWORD size, BOOL system) {
    for (int i = 0; i < MAX_MODULES; i++)
        if (!p->modules[i].end) {
            p->modules[i] = (Module){base, base + size, system};
            return;
        }
}

static void remove_module(Process *p, uintptr_t base) {
    for (int i = 0; i < MAX_MODULES; i++) {
        Module *m = &p->modules[i];
        if (!m->end || m->base != base) continue;
        for (unsigned k = 0; k < p->count; k++)
            if (p->points[k].address >= m->base && p->points[k].address < m->end) {
                p->points[k].address = 0;
                p->points[k].set = FALSE;
            }
        *m = (Module){0};
    }
}

static void instrument(Process *p, uintptr_t base, HANDLE file) {
    IMAGE_NT_HEADERS nt;
    IMAGE_EXPORT_DIRECTORY exports;
    char name[64] = {0};
    if (!headers(p, base, &nt)) return;
    DWORD at = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (at && peek(p, base + at, &exports, sizeof exports))
        for (unsigned i = 0; i < sizeof name - 1; i++)
        if (!peek(p, base + exports.Name + i, &name[i], 1) || !name[i]) break;
    add_module(p, base, nt.OptionalHeader.SizeOfImage, is_system(file, name));
    for (unsigned i = 0; i < API_COUNT; i++) {
        uintptr_t address = base + targets[i].offset;
        BOOL known = FALSE;
        if (_stricmp(name, targets[i].module)) continue;
        for (unsigned k = 0; k < p->count; k++)
            if (p->points[k].address == address) known = TRUE;
        if (known || p->count == MAX_POINTS) continue;
        Point *point = &p->points[p->count];
        if (!peek(p, address, &point->original, 1)) continue;
        point->address = address;
        point->api = i;
        point->hits = point->seen = 0;
        point->set = TRUE;
        p->count++;
        poke(p, address, 0xCC);
    }
}

static void add_process(DEBUG_EVENT *e) {
    CREATE_PROCESS_DEBUG_INFO *info = &e->u.CreateProcessInfo;
    wchar_t path[MAX_PATH] = L"";
    DWORD length = MAX_PATH;
    IMAGE_NT_HEADERS nt;
    int slot = 0;
    while (slot < MAX_PROCESSES && processes[slot]) slot++;
    if (slot < MAX_PROCESSES) {
        Process *p = processes[slot] = calloc(1, sizeof *p);
        if (!p) exit(1);
        p->id = e->dwProcessId;
        p->handle = info->hProcess;
        p->base = (uintptr_t)info->lpBaseOfImage;
        if (headers(p, p->base, &nt)) p->size = nt.OptionalHeader.SizeOfImage;
        QueryFullProcessImageNameW(p->handle, 0, path, &length);
        to_utf8(path, p->image, sizeof p->image);
        add_thread(p->id, e->dwThreadId, info->hThread);
    }
    if (info->hFile) CloseHandle(info->hFile);
}

/* Clear PEB.BeingDebugged so the simplest check does not stop the program. Wine uses that field
 * to decide whether a debugger gets exceptions, so it is left alone there. */
static void hide(Process *p) {
    typedef LONG(NTAPI * Query)(HANDLE, int, void *, ULONG, ULONG *);
    struct {
        void *exit, *peb, *rest[4];
    } basic = {0};
    Query query = (Query)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtQueryInformationProcess");
    if (GetProcAddress(GetModuleHandleA("ntdll"), "wine_get_version")) return;
    if (query && !query(p->handle, 0, &basic, sizeof basic, NULL) && basic.peb)
        poke(p, (uintptr_t)basic.peb + 2, 0);
}

/* Only one thread runs while a breakpoint is lifted, or the others could slip past it. */
static void hold_others(Process *p, DWORD thread, BOOL hold) {
    p->stepping = hold;
    for (int i = 0; i < MAX_THREADS; i++) {
        if (!threads[i].id || threads[i].process != p->id || threads[i].id == thread) continue;
        if (hold) threads[i].held = SuspendThread(threads[i].handle) != (DWORD)-1;
        else if (threads[i].held) {
            threads[i].held = FALSE;
            ResumeThread(threads[i].handle);
        }
    }
}

static DWORD on_exception(DEBUG_EVENT *e) {
    EXCEPTION_RECORD *r = &e->u.Exception.ExceptionRecord;
    Process *p = find_process(e->dwProcessId);
    Thread *t = find_thread(e->dwThreadId);
    uintptr_t at = (uintptr_t)r->ExceptionAddress;
    CONTEXT c = {.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER};

    if (!p || !t) return DBG_EXCEPTION_NOT_HANDLED;
    if (r->ExceptionCode == EXCEPTION_SINGLE_STEP && t->stepping) {
        if (t->stepping->set) poke(p, t->stepping->address, 0xCC);
        t->stepping = NULL;
        hold_others(p, t->id, FALSE);
        return DBG_CONTINUE;
    }
    if (r->ExceptionCode != EXCEPTION_BREAKPOINT) return DBG_EXCEPTION_NOT_HANDLED;
    for (unsigned i = 0; i < p->count; i++) {
        Point *point = &p->points[i];
        if (point->address != at || !GetThreadContext(t->handle, &c)) continue;
        c.IP = at;
        /* A thread that hit this while another was stepping goes back and hits it again. */
        if (point->set && !p->stepping) {
            uintptr_t caller = 0;
            peek(p, c.SP, &caller, sizeof caller);
            if (!from_windows(p, caller)) {
                log_call(p, e->dwThreadId, &APIS[point->api], &c, caller);
                point->hits++;
            }
            poke(p, at, point->original);
            if (point->hits >= MAX_HITS || ++point->seen >= MAX_SEEN || calls >= MAX_CALLS) {
                point->set = FALSE;
            } else {
                c.EFlags |= 0x100;
                t->stepping = point;
                hold_others(p, t->id, TRUE);
            }
        }
        SetThreadContext(t->handle, &c);
        return DBG_CONTINUE;
    }
    if (!p->started) { /* the loader's own breakpoint */
        p->started = TRUE;
        hide(p);
        return DBG_CONTINUE;
    }
    return DBG_EXCEPTION_NOT_HANDLED;
}

static unsigned remove_process(DWORD id) {
    unsigned left = 0;
    for (int i = 0; i < MAX_THREADS; i++)
        if (threads[i].id && threads[i].process == id) threads[i] = (Thread){0};
    for (int i = 0; i < MAX_PROCESSES; i++) {
        if (processes[i] && processes[i]->id == id) {
            free(processes[i]);
            processes[i] = NULL;
        }
        left += processes[i] != NULL;
    }
    return left;
}

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOW startup = {.cb = sizeof startup};
    PROCESS_INFORMATION started;
    DEBUG_EVENT e;
    wchar_t command[32768] = L"";

    if (argc < 4 || !(out = _wfopen(argv[1], L"wb"))) {
        fputs("usage: tracer OUT.jsonl SECONDS PROGRAM [ARGUMENTS...]\n", stderr);
        return 2;
    }
    for (int i = 3; i < argc; i++) {
        if (wcslen(command) + wcslen(argv[i]) + 4 > 32768) return 2;
        wcscat(wcscat(wcscat(command, i > 3 ? L" \"" : L"\""), argv[i]), L"\"");
    }
    resolve();
    if (!CreateProcessW(NULL, command, NULL, NULL, FALSE, DEBUG_PROCESS, NULL, NULL, &startup, &started)) {
        fprintf(stderr, "could not start the program: %lu\n", GetLastError());
        return 1;
    }
    /* Closing the tracer ends everything it started. */
    DebugSetProcessKillOnExit(TRUE);
    ULONGLONG end = GetTickCount64() + _wtoi(argv[2]) * 1000ULL;
    while (GetTickCount64() < end) {
        DWORD verdict = DBG_CONTINUE;
        if (!WaitForDebugEvent(&e, 200)) continue;
        Process *p = find_process(e.dwProcessId);
        BOOL last = FALSE;
        switch (e.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT: add_process(&e); break;
        case EXIT_PROCESS_DEBUG_EVENT: last = !remove_process(e.dwProcessId); break;
        case CREATE_THREAD_DEBUG_EVENT:
            add_thread(e.dwProcessId, e.dwThreadId, e.u.CreateThread.hThread);
            /* Born while a breakpoint is lifted: it waits like the others. */
            if (p && p->stepping) {
                Thread *t = find_thread(e.dwThreadId);
                if (t) t->held = SuspendThread(t->handle) != (DWORD)-1;
            }
            break;
        case EXIT_THREAD_DEBUG_EVENT: {
            Thread *t = find_thread(e.dwThreadId);
            if (t) *t = (Thread){0};
            break;
        }
        case LOAD_DLL_DEBUG_EVENT:
            if (p) instrument(p, (uintptr_t)e.u.LoadDll.lpBaseOfDll, e.u.LoadDll.hFile);
            if (e.u.LoadDll.hFile) CloseHandle(e.u.LoadDll.hFile);
            break;
        case UNLOAD_DLL_DEBUG_EVENT:
            if (p) remove_module(p, (uintptr_t)e.u.UnloadDll.lpBaseOfDll);
            break;
        case EXCEPTION_DEBUG_EVENT: verdict = on_exception(&e); break;
        }
        ContinueDebugEvent(e.dwProcessId, e.dwThreadId, verdict);
        if (last) break;
    }
    fclose(out);
    return 0;
}
