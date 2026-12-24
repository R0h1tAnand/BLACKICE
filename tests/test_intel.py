import json
from pathlib import Path

import pytest
import yaml
from conftest import build

from blackice.analysis import Analysis, Options, analyze
from blackice.intel import report, sigma, similarity, stix, yara
from blackice.store import Store


@pytest.fixture(scope="module")
def result(injector: Path) -> Analysis:
    return analyze(injector, Options(ghidra=False, capa=False, floss=False))


def test_yara_rule_matches_its_sample_only(
    result: Analysis, injector: Path, tmp_path: Path
) -> None:
    other = build(tmp_path, "clean.c")
    rule = yara.generate(result, injector.read_bytes())
    matches = yara.test(rule, [injector, other])
    assert matches[str(injector)] and not matches[str(other)]


def test_sigma_rules_parse(result: Analysis) -> None:
    rules = [yaml.safe_load(r) for r in sigma.generate(result)]
    assert {"process_creation", "dns_query", "registry_set"} <= {
        r["logsource"]["category"] for r in rules
    }


def test_stix_bundle_holds_the_indicators(result: Analysis) -> None:
    objects = json.loads(stix.bundle(result))["objects"]
    patterns = [o.get("pattern", "") for o in objects]
    assert any("update.blackice.test" in p for p in patterns)
    assert any(o["type"] == "attack-pattern" for o in objects)


def test_report_and_store(result: Analysis, tmp_path: Path) -> None:
    assert result.pe.sha256 in report.markdown(result)
    hostile = result.model_copy(update={"name": "<script>alert(1)</script>.exe"})
    page = report.html(hostile)
    assert result.pe.sha256 in page and "<script" not in page
    store = Store(tmp_path)
    store.save(result)
    assert store.summaries()[0].high >= 1
    assert store.get(result.pe.sha256[:8]) is not None
    assert store.get("../etc") is None
    assert store.delete(result.pe.sha256)


def test_sample_is_identical_to_itself(result: Analysis) -> None:
    assert similarity.compare(result, result).score == 1.0
