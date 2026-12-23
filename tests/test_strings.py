from pathlib import Path

from blackice import capa, iocs, strings


def test_static_strings_have_addresses(injector: Path) -> None:
    found = strings.static(injector.read_bytes())
    c2 = next(s for s in found if "gate.php" in s.value)
    assert c2.address > 0x140000000


def test_iocs(injector: Path) -> None:
    values = {(i.kind, i.value) for i in iocs.extract(strings.static(injector.read_bytes()))}
    assert ("url", "http://update.blackice.test/gate.php") in values
    assert ("domain", "update.blackice.test") in values
    assert any(kind == "registry" and value.endswith("Run") for kind, value in values)


def test_ioc_noise_is_dropped() -> None:
    assert list(iocs.scan("6.0.0.0 http://schemas.microsoft.com/x kernel32.dll")) == []


def test_floss_document() -> None:
    document = {"strings": {"stack_strings": [{"string": "cmd.exe", "function": 0x401000}]}}
    (item,) = strings.parse_floss(document)
    assert (item.kind, item.location) == ("stack", "0x401000")


def test_capa_findings_keep_match_addresses() -> None:
    rule = {
        "meta": {"namespace": "persistence/registry", "attack": [{"id": "T1547.001"}]},
        "matches": [[{"type": "absolute", "value": 0x401000}, {}]],
    }
    library = {"meta": {"lib": True, "namespace": "x"}, "matches": []}
    (finding,) = capa.findings({"rules": {"persist via Run key": rule, "helper": library}})
    assert finding.attack == ["T1547.001"]
    assert finding.evidence[0].location == "0x401000"
