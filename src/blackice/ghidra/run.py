import subprocess
import sys
import tempfile
from pathlib import Path

from blackice import paths
from blackice.code import CodeInfo


def run(binary: Path, timeout: int = 1800) -> CodeInfo:
    if not (paths.ghidra_dir() / "Ghidra").is_dir():
        raise RuntimeError("Ghidra not found; set GHIDRA_INSTALL_DIR")
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "code.json"
        command = [sys.executable, "-m", "blackice.ghidra.extract", str(binary), str(output)]
        try:
            done = subprocess.run(command, capture_output=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired as error:
            raise RuntimeError(f"Ghidra exceeded {timeout} seconds") from error
        if done.returncode or not output.is_file():
            tail = done.stderr.decode(errors="replace").strip().splitlines()[-1:]
            raise RuntimeError(f"Ghidra failed: {' '.join(tail)}")
        return CodeInfo.model_validate_json(output.read_text())
