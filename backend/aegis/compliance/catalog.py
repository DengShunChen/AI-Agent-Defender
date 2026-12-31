"""Security-standard catalogs: control IDs and short titles per standard, with provenance.

Catalogs are versioned YAML under ``data/``. Every catalog records where its IDs came from
(``source_url``), which edition (``version``) and when they were checked (``retrieved``); the
loader refuses a catalog without them and copies them onto every control, so any control in a
report can be traced back to its primary source.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Literal, Optional

import yaml
from pydantic import BaseModel, Field

DATA_DIR = Path(__file__).parent / "data"
CATALOG_FILES: Dict[str, str] = {
    "owasp_llm_2025": "owasp_llm_2025.yaml",
    "owasp_asi_2026": "owasp_asi_2026.yaml",
    "mitre_atlas": "mitre_atlas.yaml",
    "tw_cyber_governance": "tw_cyber_governance.yaml",
    "tw_cyber_security_act": "tw_cyber_security_act.yaml",
    "nist_csf_2": "nist_csf_2.yaml",
    "nist_ai_rmf_1_0": "nist_ai_rmf_1_0.yaml",
    "nist_ai_600_1": "nist_ai_600_1.yaml",
    "iso_iec_42001_2023": "iso_iec_42001_2023.yaml",
    "eu_ai_act": "eu_ai_act.yaml",
}
REQUIRED_FIELDS = ("standard", "name", "version", "kind", "source_url", "retrieved", "controls")


class CatalogError(ValueError):
    """A catalog file is malformed or lacks provenance."""


class Control(BaseModel):
    standard: str
    id: str
    title: str
    title_zh: Optional[str] = None
    parent: Optional[str] = None
    applicability: Literal["in_scope", "not_applicable"] = "in_scope"
    na_rationale: Optional[str] = None
    manual_requirements: List[str] = Field(default_factory=list)
    # Provenance, copied from the catalog unless the control has its own source page.
    source_url: str
    version: str
    retrieved: str


class Catalog(BaseModel):
    standard: str
    name: str
    version: str
    kind: Literal["threat", "governance"]
    source_url: str
    retrieved: str
    source_sha256: Optional[str] = None
    note: Optional[str] = None
    controls: List[Control]

    def get(self, control_id: str) -> Optional[Control]:
        return next((c for c in self.controls if c.id == control_id), None)

    @property
    def ids(self) -> List[str]:
        return [c.id for c in self.controls]


def _parse(path: Path) -> Catalog:
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    missing = [f for f in REQUIRED_FIELDS if not raw.get(f)]
    if missing:
        raise CatalogError(f"{path.name}: missing required field(s) {missing}")
    version, retrieved = str(raw["version"]), str(raw["retrieved"])
    controls: List[Control] = []
    seen: set[str] = set()
    for entry in raw["controls"]:
        cid = entry.get("id")
        if not cid or not entry.get("title"):
            raise CatalogError(f"{path.name}: control without id/title: {entry!r}")
        if cid in seen:
            raise CatalogError(f"{path.name}: duplicate control id {cid}")
        seen.add(cid)
        not_applicable = entry.get("applicability") == "not_applicable"
        if not_applicable and not entry.get("na_rationale"):
            raise CatalogError(f"{path.name}: {cid} is not_applicable without na_rationale")
        # In-scope governance controls need human evidence requirements; a control scoped out as
        # not_applicable carries its na_rationale instead (there is no human duty to evidence it).
        if raw["kind"] == "governance" and not not_applicable and not entry.get("manual_requirements"):
            raise CatalogError(f"{path.name}: governance control {cid} requires human evidence requirements")
        fields = {k: v for k, v in entry.items() if k != "source_url"}
        controls.append(Control(standard=raw["standard"], version=version, retrieved=retrieved,
                                source_url=entry.get("source_url") or raw["source_url"], **fields))
    return Catalog(standard=raw["standard"], name=raw["name"], version=version, kind=raw["kind"],
                   source_url=raw["source_url"], retrieved=retrieved,
                   source_sha256=raw.get("source_sha256"), note=raw.get("note"), controls=controls)


@lru_cache(maxsize=None)
def load_catalogs() -> Dict[str, Catalog]:
    catalogs = {}
    for key, filename in CATALOG_FILES.items():
        catalog = _parse(DATA_DIR / filename)
        if catalog.standard != key:
            raise CatalogError(f"{filename}: standard is {catalog.standard!r}, expected {key!r}")
        catalogs[key] = catalog
    return catalogs


def load_catalog(standard: str) -> Catalog:
    catalogs = load_catalogs()
    if standard not in catalogs:
        raise KeyError(f"unknown standard {standard!r}; known: {sorted(catalogs)}")
    return catalogs[standard]
