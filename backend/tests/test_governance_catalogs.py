"""Domestic/international governance baselines must not become automatic certification."""

import json

from click.testing import CliRunner

from aegis.compliance import build_combined_report, load_catalogs
from aegis.compliance.posture import CHECKS, governance_support
from aegis.engine import AegisEngine


def test_domestic_and_international_governance_have_sources_and_review_requirements():
    catalogs = load_catalogs()
    domestic = catalogs["tw_cyber_governance"]
    nist = catalogs["nist_csf_2"]
    assert domestic.kind == nist.kind == "governance"
    assert domestic.version == "2026-01-07" and "law.moda.gov.tw" in domestic.source_url
    assert {c.id for c in nist.controls} == {"GV", "ID", "PR", "DE", "RS", "RC"}
    for catalog in (domestic, nist):
        assert catalog.note and catalog.retrieved
        assert all(c.manual_requirements and c.source_url for c in catalog.controls)


def test_governance_support_crosswalk_has_known_checks_and_controls():
    catalogs = load_catalogs()
    check_ids = {c.check_id for c in CHECKS}
    for check, frameworks in governance_support().items():
        assert check in check_ids
        for framework, ids in frameworks.items():
            assert catalogs[framework].kind == "governance"
            assert set(ids) <= set(catalogs[framework].ids)


def test_governance_remains_manual_despite_passing_supporting_technical_checks(tmp_path):
    report = build_combined_report(AegisEngine(db_path=tmp_path / "manual.db"))
    governance = [s for s in report.standards if s.kind == "governance"]
    assert len(governance) == 2
    for standard in governance:
        assert all(c.status == "MANUAL" for c in standard.controls)
        assert all(c.manual_requirements and c.notes for c in standard.controls)
        assert standard.catalog_note
        assert standard.summary["pass_pct_of_technical"] is None
    nist = next(s for s in governance if s.standard == "nist_csf_2")
    assert next(c for c in nist.controls if c.id == "PR").posture_checks


def test_known_technical_failure_still_surfaces_under_manual_governance(tmp_path):
    engine = AegisEngine(db_path=tmp_path / "failure.db")
    engine.policy_manager.profile.enable_dlp_redaction = False
    report = build_combined_report(engine)
    nist = next(s for s in report.standards if s.standard == "nist_csf_2")
    domestic = next(s for s in report.standards if s.standard == "tw_cyber_governance")
    assert next(c for c in nist.controls if c.id == "PR").status == "FAIL"
    assert next(c for c in domestic.controls if c.id == "TW-11-CONTROLS").status == "FAIL"
    assert next(c for c in nist.controls if c.id == "RC").status == "MANUAL"


def test_cli_can_select_each_new_governance_catalog(tmp_path, monkeypatch):
    import aegis.cli as cli
    monkeypatch.setattr(cli, "default_db_path", lambda: tmp_path / "cli.db")
    for standard in ("tw_cyber_governance", "nist_csf_2"):
        result = CliRunner().invoke(cli.main, ["compliance", "--standard", standard, "--json-out"])
        assert result.exit_code == 0, result.output
        data = json.loads(result.output)
        assert [s["standard"] for s in data["standards"]] == [standard]
        assert all(c["status"] == "MANUAL" for c in data["standards"][0]["controls"])
