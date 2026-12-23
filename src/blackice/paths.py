"""Where BLACKICE keeps fetched data and analysis results."""

import os
from pathlib import Path


def home() -> Path:
    default = Path.home() / ".local" / "share" / "blackice"
    path = Path(os.environ.get("BLACKICE_HOME", default))
    path.mkdir(parents=True, exist_ok=True)
    return path


def capa_rules() -> Path:
    return home() / "capa-rules"


def capa_signatures() -> Path:
    return home() / "capa-sigs"


def attack_data() -> Path:
    return home() / "attack.json"


def ghidra_dir() -> Path:
    return Path(os.environ.get("GHIDRA_INSTALL_DIR", "/usr/share/ghidra"))
