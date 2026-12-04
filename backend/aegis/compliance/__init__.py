"""Security-standard compliance checks for AegisAgent.

Three layers, all data-driven (``data/*.yaml``):

* **mapping**  - every detection (rule + AttackCategory) -> controls in OWASP LLM Top 10 2025,
  OWASP Top 10 for Agentic Applications 2026 and MITRE ATLAS, applied at report time.
* **posture**  - atomic configuration checks of the live deployment, each mapped to many controls.
* **evidence** - coverage demonstrated by sandbox test runs, attributed per control by intent.

Reports never claim certification; see :data:`aegis.compliance.report.DISCLAIMER`.
"""

from aegis.compliance.catalog import Catalog, CatalogError, Control, load_catalog, load_catalogs
from aegis.compliance.evidence import Evidence, load_evidence
from aegis.compliance.mapping import controls_for, map_events, map_findings
from aegis.compliance.posture import run_posture
from aegis.compliance.report import (
    DISCLAIMER,
    CombinedReport,
    StandardReport,
    build_combined_report,
    build_standard_report,
)

__all__ = [
    "Catalog", "CatalogError", "Control", "load_catalog", "load_catalogs",
    "Evidence", "load_evidence",
    "controls_for", "map_events", "map_findings",
    "run_posture",
    "DISCLAIMER", "CombinedReport", "StandardReport", "build_combined_report", "build_standard_report",
]
