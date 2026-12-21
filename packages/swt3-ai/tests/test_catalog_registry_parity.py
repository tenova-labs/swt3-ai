"""Parity checks between the SDK procedure lists and the UCT registry.

Runs only in a source checkout where packages/libswt3/uct-registry.json
is present; skipped in installed-package contexts.
"""

import json
import re
from pathlib import Path

import pytest

from swt3_ai.clearing import AI_PROCEDURES
from swt3_ai.procedures import PROCEDURE_CATALOG

REGISTRY_PATH = Path(__file__).resolve().parents[2] / "libswt3" / "uct-registry.json"

# Infrastructure (INF) procedures are evaluated server-side and are not part
# of the SDK catalog.
SDK_NAMESPACES = {"AI", "A2A", "FIN", "CON", "HCF", "NHI", "HBOM", "DPP", "ADR"}

# Retired procedures stay in the registry and the validation list so existing
# anchors remain verifiable, but are not offered in the catalog.
RETIRED = {"HCF-PRIV.1"}

# Catalog labels pending alignment with registry titles.
TITLE_ALIGNMENT_PENDING = {
    "AI-ACC.1", "AI-CHR.1", "AI-ENV.1", "AI-ENV.2", "AI-FAIR.3",
    "AI-GOV.1", "AI-GOV.2", "AI-GOV.3", "AI-GOV.4", "AI-GOV.5",
    "AI-HW.1", "AI-HW.3", "AI-IMPACT.1", "AI-LOG.1", "AI-SAFE.1",
    "AI-SEC.1", "AI-SEC.2", "AI-TRUST.1", "AI-VIO.1",
}


def _short_title(title: str) -> str:
    return re.split(r" \u2014 | - ", title)[0].strip()


@pytest.fixture(scope="module")
def registry():
    if not REGISTRY_PATH.exists():
        pytest.skip("UCT registry not available outside the source tree")
    with REGISTRY_PATH.open(encoding="utf-8") as fh:
        return json.load(fh)["procedures"]


@pytest.fixture(scope="module")
def sdk_registry_ids(registry):
    return {pid for pid, p in registry.items() if p["namespace"] in SDK_NAMESPACES}


def test_catalog_ids_match_registry(sdk_registry_ids):
    catalog_ids = {entry["id"] for entry in PROCEDURE_CATALOG}
    offered = sdk_registry_ids - RETIRED
    assert sorted(offered - catalog_ids) == []
    assert sorted(catalog_ids - offered) == []


def test_retired_procedures_remain_in_registry(registry):
    assert sorted(RETIRED - set(registry)) == []


def test_catalog_has_no_duplicate_ids():
    ids = [entry["id"] for entry in PROCEDURE_CATALOG]
    assert len(ids) == len(set(ids))


def test_clearing_list_matches_registry(sdk_registry_ids):
    clearing_ids = set(AI_PROCEDURES)
    assert sorted(sdk_registry_ids - clearing_ids) == []
    assert sorted(clearing_ids - sdk_registry_ids) == []


def test_catalog_names_match_registry_titles(registry):
    mismatched = [
        (entry["id"], entry["name"], _short_title(registry[entry["id"]]["title"]))
        for entry in PROCEDURE_CATALOG
        if entry["id"] in registry
        and entry["id"] not in TITLE_ALIGNMENT_PENDING
        and entry["name"] != _short_title(registry[entry["id"]]["title"])
    ]
    assert mismatched == []
