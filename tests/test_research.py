import shutil
import subprocess
from pathlib import Path

import pytest

from blackice.analysis import Options, analyze
from blackice.research import driver as driver_module
from blackice.research import fuzz, source, surface


def test_ctl_code() -> None:
    item = driver_module.decode(0x80002007)
    assert item and (item.device, item.function, item.method) == (0x8000, 0x801, "NEITHER")
    assert driver_module.decode(0x1000) is None and driver_module.decode(0xFFFFFFFF) is None


def test_driver_surface(driver: Path) -> None:
    result = analyze(driver, Options(ghidra=False, capa=False, floss=False))
    assert result.pe.kind == "Driver"
    ids = {f.id for f in result.findings}
    assert {"driver.MmMapIoSpace", "driver.neither.80002007", "driver.device-acl"} <= ids


def test_source_audit() -> None:
    code = """
    // strcpy(a, b) in a comment is ignored
    void f(char *in, size_t n) {
        char b[8];
        strcpy(b, "ok");
        strcpy(b, in);
        memcpy(b, in, sizeof b);
        memcpy(b, in, n);
        printf(in);
        printf("%d", 1);
    }
    """
    found = {f.id.split(".")[1]: f for f in source.audit_text(code, "a.c")}
    assert set(found) == {"strcpy", "copy-length", "format"}
    assert [e.location for e in found["strcpy"].evidence] == ["a.c:6"]
    assert [e.location for e in found["copy-length"].evidence] == ["a.c:8"]


def test_unquoted_service_path(tmp_path: Path) -> None:
    export = tmp_path / "services.reg"
    export.write_text(
        "Windows Registry Editor Version 5.00\n\n"
        "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Bad]\n"
        '"ImagePath"="C:\\\\Program Files\\\\My App\\\\svc.exe -k"\n\n'
        "[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Good]\n"
        '"ImagePath"="\\"C:\\\\Program Files\\\\My App\\\\svc.exe\\""\n'
    )
    assert [f.id for f in surface.service_findings(export)] == ["service.unquoted.Bad"]


@pytest.mark.skipif(not shutil.which("gcc"), reason="gcc is not installed")
def test_fuzzer_finds_the_planted_bugs(tmp_path: Path) -> None:
    target = tmp_path / "parser"
    root = Path(__file__).parent.parent
    subprocess.run(
        ["gcc", "-g", "-fsanitize=address", "-o", target, root / "targets" / "ioctl_parser.c"],
        check=True,
    )
    result = fuzz.fuzz(target, tmp_path / "crashes", [b"\x01\0\0\0hi", b"\x02\0\0\0hi"], 8)
    assert result.crashes
    assert all(Path(c.input_path).is_file() for c in result.crashes)


def test_fuzzer_refuses_windows_binaries(injector: Path, tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        fuzz.fuzz(injector, tmp_path)
