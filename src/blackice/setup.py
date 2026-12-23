"""Fetch the third-party rule sets that are not shipped with BLACKICE."""

import io
import json
import shutil
import tarfile
import urllib.request
from collections.abc import Callable
from importlib.metadata import version

from blackice import paths

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)
SIGNATURES = (
    "1_flare_msvc_rtf_32_64.sig",
    "2_flare_msvc_atlmfc_32_64.sig",
    "3_flare_common_libs.sig",
)


def _fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "blackice-setup"})
    with urllib.request.urlopen(request, timeout=180) as response:  # noqa: S310
        data: bytes = response.read()
    return data


def _rules(tag: str) -> None:
    archive = _fetch(f"https://github.com/mandiant/capa-rules/archive/refs/tags/{tag}.tar.gz")
    staging = paths.home() / "rules-staging"
    shutil.rmtree(staging, ignore_errors=True)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        tar.extractall(staging, filter="data")
    shutil.rmtree(paths.capa_rules(), ignore_errors=True)
    next(staging.iterdir()).rename(paths.capa_rules())
    shutil.rmtree(staging)


def _signatures(tag: str) -> None:
    paths.capa_signatures().mkdir(exist_ok=True)
    for name in SIGNATURES:
        url = f"https://raw.githubusercontent.com/mandiant/capa/{tag}/sigs/{name}"
        (paths.capa_signatures() / name).write_bytes(_fetch(url))


def reduce_attack(bundle: bytes) -> dict[str, dict[str, object]]:
    """Keep only id, name and tactics for every current technique."""
    table: dict[str, dict[str, object]] = {}
    for item in json.loads(bundle)["objects"]:
        if (
            item["type"] != "attack-pattern"
            or item.get("revoked")
            or item.get("x_mitre_deprecated")
        ):
            continue
        ids = [
            r["external_id"]
            for r in item.get("external_references", [])
            if r.get("source_name") == "mitre-attack"
        ]
        if ids:
            table[ids[0]] = {
                "name": item["name"],
                "tactics": [p["phase_name"] for p in item.get("kill_chain_phases", [])],
            }
    return table


def run(say: Callable[[str], None]) -> None:
    tag = f"v{version('flare-capa')}"
    say(f"Fetching capa rules {tag}")
    _rules(tag)
    say("Fetching capa function signatures")
    _signatures(tag)
    say("Fetching MITRE ATT&CK Enterprise")
    paths.attack_data().write_text(json.dumps(reduce_attack(_fetch(ATTACK_URL))))
