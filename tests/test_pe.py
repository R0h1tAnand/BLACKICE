from pathlib import Path

import pytest

from blackice import pe
from blackice.model import Severity


def test_parses_structure(injector: Path) -> None:
    info = pe.parse(injector.read_bytes())
    assert info.bits == 64 and info.kind == "EXE"
    assert {".text", ".rdata", ".idata"} <= {s.name for s in info.sections}
    assert any(i.name == "CreateRemoteThread" for i in info.imports)
    assert info.entry_point > info.image_base
    assert len(info.sha256) == 64 and info.entropy_map


def test_injection_chain_is_high_with_import_evidence(injector: Path) -> None:
    results = {f.id: f for f in pe.findings(pe.parse(injector.read_bytes()))}
    injection = results["api.injection"]
    assert injection.severity is Severity.HIGH
    assert any("WriteProcessMemory" in e.excerpt for e in injection.evidence)


def test_rejects_non_pe() -> None:
    with pytest.raises(pe.NotPE):
        pe.parse(b"MZ not really")


def test_entropy() -> None:
    assert pe.entropy(b"") == 0
    assert pe.entropy(bytes(range(256))) == 8.0
