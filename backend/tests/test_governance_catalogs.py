"""Domestic/international governance baselines must not become automatic certification."""

import json

from click.testing import CliRunner

from aegis.compliance import build_combined_report, load_catalogs
from aegis.compliance.posture import CHECKS, governance_support
from aegis.engine import AegisEngine


GOVERNANCE_COUNTS = {
    "tw_cyber_governance": 5,
    "tw_cyber_security_act": 8,
    "nist_csf_2": 6,
    "nist_ai_rmf_1_0": 8,
    "iso_iec_42001_2023": 7,
    "eu_ai_act": 6,
}


def test_domestic_and_international_governance_have_sources_and_review_requirements():
    catalogs = load_catalogs()
    for name, expected_count in GOVERNANCE_COUNTS.items():
        cat = catalogs[name]
        assert cat.kind == "governance"
        assert len(cat.controls) == expected_count
        assert cat.note and cat.retrieved and cat.source_url.startswith("https://")
        assert all(c.manual_requirements and c.source_url.startswith("https://") for c in cat.controls)
    assert catalogs["tw_cyber_governance"].version == "2026-01-07"
    assert "law.moda.gov.tw" in catalogs["tw_cyber_governance"].source_url
    assert "law.moj.gov.tw" in catalogs["tw_cyber_security_act"].source_url
    assert {c.id for c in catalogs["nist_csf_2"].controls} == {"GV", "ID", "PR", "DE", "RS", "RC"}


def test_standards_api_publishes_audit_scope_and_manual_evidence_counts(tmp_path):
    from fastapi.testclient import TestClient
    from aegis.api import create_app

    app = create_app(db_path=tmp_path / "scope-api.db", admin_token="test-standards-scope",
                     start_services=False)
    with TestClient(app) as client:
        response = client.get("/api/compliance/standards",
                              headers={"X-Aegis-Token": "test-standards-scope"})
    assert response.status_code == 200
    rows = {row["standard"]: row for row in response.json()}
    assert len(rows) == 9
    for name, count in GOVERNANCE_COUNTS.items():
        assert rows[name]["kind"] == "governance"
        assert rows[name]["scope_note"] and rows[name]["source_url"]
        assert rows[name]["manual_evidence_controls"] == count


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
    assert len(governance) == 6
    assert {s.standard for s in governance} == set(GOVERNANCE_COUNTS)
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
    tw_act = next(s for s in report.standards if s.standard == "tw_cyber_security_act")
    ai_rmf = next(s for s in report.standards if s.standard == "nist_ai_rmf_1_0")
    iso42001 = next(s for s in report.standards if s.standard == "iso_iec_42001_2023")
    eu_act = next(s for s in report.standards if s.standard == "eu_ai_act")
    assert next(c for c in nist.controls if c.id == "PR").status == "FAIL"
    assert next(c for c in domestic.controls if c.id == "TW-11-CONTROLS").status == "FAIL"
    assert next(c for c in tw_act.controls if c.id == "ACT-PDPA-LINK").status == "FAIL"
    assert next(c for c in ai_rmf.controls if c.id == "GAI-2.4").status == "FAIL"
    assert next(c for c in iso42001.controls if c.id == "AIMS-A7-DATA").status == "FAIL"
    assert next(c for c in eu_act.controls if c.id == "ART-15").status == "FAIL"
    assert next(c for c in nist.controls if c.id == "RC").status == "MANUAL"


def test_cli_can_select_each_new_governance_catalog(tmp_path, monkeypatch):
    import aegis.cli as cli
    monkeypatch.setattr(cli, "default_db_path", lambda: tmp_path / "cli.db")
    for standard in GOVERNANCE_COUNTS:
        result = CliRunner().invoke(cli.main, ["compliance", "--standard", standard, "--json-out"])
        assert result.exit_code == 0, result.output
        data = json.loads(result.output)
        assert [s["standard"] for s in data["standards"]] == [standard]
        assert all(c["status"] == "MANUAL" for c in data["standards"][0]["controls"])
