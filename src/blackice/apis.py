"""Windows APIs worth a second look, grouped by the behaviour they enable."""

from dataclasses import dataclass

from blackice.model import Severity


@dataclass(frozen=True)
class Behaviour:
    key: str
    title: str
    attack: tuple[str, ...]
    # Severity when one API of the group is present.
    base: Severity
    apis: frozenset[str]
    # Raised to HIGH when at least one API of every step is imported together.
    chain: tuple[frozenset[str], ...] = ()


def _set(names: str) -> frozenset[str]:
    return frozenset(names.split())


BEHAVIOURS: tuple[Behaviour, ...] = (
    Behaviour(
        "injection",
        "Process injection",
        ("T1055",),
        Severity.LOW,
        _set(
            "VirtualAllocEx WriteProcessMemory CreateRemoteThread CreateRemoteThreadEx "
            "NtCreateThreadEx RtlCreateUserThread QueueUserAPC NtQueueApcThread "
            "NtMapViewOfSection NtUnmapViewOfSection SetThreadContext NtWriteVirtualMemory "
            "NtAllocateVirtualMemory VirtualProtectEx"
        ),
        chain=(
            _set("VirtualAllocEx NtAllocateVirtualMemory NtMapViewOfSection"),
            _set("WriteProcessMemory NtWriteVirtualMemory NtMapViewOfSection"),
            _set(
                "CreateRemoteThread CreateRemoteThreadEx NtCreateThreadEx RtlCreateUserThread "
                "QueueUserAPC NtQueueApcThread SetThreadContext"
            ),
        ),
    ),
    Behaviour(
        "process-access",
        "Access to other processes",
        ("T1057",),
        Severity.LOW,
        _set(
            "OpenProcess ReadProcessMemory CreateToolhelp32Snapshot Process32First Process32Next "
            "Process32FirstW Process32NextW EnumProcesses NtQuerySystemInformation"
        ),
    ),
    Behaviour(
        "credential-access",
        "Credential access",
        ("T1003",),
        Severity.MEDIUM,
        _set(
            "MiniDumpWriteDump LsaRetrievePrivateData CredEnumerateA CredEnumerateW "
            "CryptUnprotectData SamIConnect"
        ),
    ),
    Behaviour(
        "privilege",
        "Token and privilege manipulation",
        ("T1134",),
        Severity.LOW,
        _set(
            "AdjustTokenPrivileges LookupPrivilegeValueA LookupPrivilegeValueW DuplicateTokenEx "
            "ImpersonateLoggedOnUser SetThreadToken CreateProcessWithTokenW OpenProcessToken"
        ),
    ),
    Behaviour(
        "persistence-registry",
        "Registry writes",
        ("T1112",),
        Severity.LOW,
        _set("RegSetValueExA RegSetValueExW RegCreateKeyExA RegCreateKeyExW RegSetKeyValueW"),
    ),
    Behaviour(
        "persistence-service",
        "Service installation or control",
        ("T1543.003",),
        Severity.MEDIUM,
        _set("CreateServiceA CreateServiceW ChangeServiceConfigA ChangeServiceConfigW"),
    ),
    Behaviour(
        "execution",
        "Process creation",
        ("T1106",),
        Severity.LOW,
        _set(
            "CreateProcessA CreateProcessW WinExec ShellExecuteA ShellExecuteW ShellExecuteExA "
            "ShellExecuteExW CreateProcessAsUserW"
        ),
    ),
    Behaviour(
        "network",
        "Network communication",
        ("T1071",),
        Severity.LOW,
        _set(
            "socket connect send recv WSAStartup InternetOpenA InternetOpenW InternetOpenUrlA "
            "InternetOpenUrlW HttpSendRequestA HttpSendRequestW WinHttpOpen WinHttpConnect "
            "WinHttpSendRequest DnsQuery_A DnsQuery_W getaddrinfo"
        ),
    ),
    Behaviour(
        "download",
        "Downloading files",
        ("T1105",),
        Severity.MEDIUM,
        _set("URLDownloadToFileA URLDownloadToFileW InternetReadFile WinHttpReadData"),
    ),
    Behaviour(
        "crypto",
        "Data encryption",
        ("T1486",),
        Severity.LOW,
        _set(
            "CryptEncrypt CryptGenKey CryptAcquireContextA CryptAcquireContextW BCryptEncrypt "
            "CryptImportKey BCryptGenerateSymmetricKey"
        ),
    ),
    Behaviour(
        "keylogging",
        "Input capture",
        ("T1056.001",),
        Severity.MEDIUM,
        _set("SetWindowsHookExA SetWindowsHookExW GetAsyncKeyState GetKeyboardState"),
    ),
    Behaviour(
        "screen-capture",
        "Screen capture",
        ("T1113",),
        Severity.LOW,
        _set("BitBlt CreateCompatibleBitmap GetDC"),
    ),
    Behaviour(
        "anti-debug",
        "Debugger detection",
        ("T1622",),
        Severity.LOW,
        _set(
            "IsDebuggerPresent CheckRemoteDebuggerPresent NtQueryInformationProcess "
            "OutputDebugStringA NtSetInformationThread"
        ),
    ),
    Behaviour(
        "dynamic-resolution",
        "Run-time API resolution",
        ("T1027.007",),
        Severity.INFO,
        _set("GetProcAddress LoadLibraryA LoadLibraryW LoadLibraryExW LdrLoadDll"),
    ),
)

SUSPICIOUS: frozenset[str] = frozenset().union(*(b.apis for b in BEHAVIOURS))
