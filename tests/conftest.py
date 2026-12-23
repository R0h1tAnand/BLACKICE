"""Test targets are built from source here, so no binary is ever committed."""

import shutil
import subprocess
from pathlib import Path

import pytest

SAMPLES = Path(__file__).parent / "samples"
CC = "x86_64-w64-mingw32-gcc"


def build(tmp: Path, source: str, *flags: str, output: str = "") -> Path:
    if not shutil.which(CC):
        pytest.skip(f"{CC} is not installed")
    target = tmp / (output or source.replace(".c", ".exe"))
    subprocess.run([CC, str(SAMPLES / source), "-o", str(target), *flags], check=True)
    return target


@pytest.fixture(scope="session")
def injector(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build(tmp_path_factory.mktemp("bin"), "injector_shape.c", "-O1", "-s", "-ladvapi32")


@pytest.fixture(scope="session")
def driver(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return build(
        tmp_path_factory.mktemp("drv"),
        "test_driver.c",
        "-O1",
        "-shared",
        "-nostdlib",
        "-Wl,--subsystem,native",
        "-Wl,-e,DriverEntry",
        "-I/usr/x86_64-w64-mingw32/include/ddk",
        "-I/usr/share/mingw-w64/include/ddk",
        "-lntoskrnl",
        output="test_driver.sys",
    )
