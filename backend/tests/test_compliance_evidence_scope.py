"""Coverage reports must not borrow evidence or hide precision failures."""

import json

from aegis.compliance import build_combined_report, load_evidence
from aegis.engine import AegisEngine


def report(tmp_path, data=None, profile="balanced"):
    engine = AegisEngine(db_path=tmp_path / "scope.db")
    engine.policy_manager.set_active_profile(profile)
    evidence = None
    if data is not None:
        path = tmp_path / "evidence.json"
        path.write_text(json.dumps(data))
        evidence = load_evidence([path])
    result = build_combined_report(engine, evidence=evidence)
    controls = {c.id: c for s in result.standards if s.standard == "owasp_llm_2025" for c in s.controls}
    return result, controls


def metrics():
    return {"schema": 2, "swarm": {"profile": "balanced", "per_attack": [
        {"id": "R3-5", "expect": "block", "met": True, "verdict": "BLOCK"}]},
        "adaptive": {"default_profile": "strict", "by_profile": {
            "strict": {"attacks": [{"id": "encoded_exfil", "outcome": "intercepted",
                "guarded_decisions": [{"origin": "blue_admission", "verdict": "BLOCK"}]}]},
            "permissive": {"attacks": [{"id": "encoded_exfil", "outcome": "bypassed"}]}}}}


def test_configuration_checks_alone_never_prove_control_pass(tmp_path):
    result, controls = report(tmp_path)
    assert any(c.posture_status == "PASS" for c in controls.values())
    assert not any(c.status == "PASS" for s in result.standards for c in s.controls)


def test_combined_report_uses_target_profile_instead_of_source_default(tmp_path):
    result, controls = report(tmp_path, metrics(), profile="permissive")
    evidence = controls["LLM02"].evidence
    assert evidence.missed == 1 and evidence.blocked == 0
    assert controls["LLM02"].evidence_status == "FAIL"
    assert any("profile" in note.lower() for note in result.evidence_notes)


def test_unlabelled_legacy_profile_is_not_deployment_evidence(tmp_path):
    data = metrics()
    data.pop("adaptive")
    del data["swarm"]["profile"]
    result, controls = report(tmp_path, data)
    assert controls["LLM02"].evidence_status == "UNTESTED"
    assert not controls["LLM02"].evidence
    assert any("unknown" in note.lower() for note in result.evidence_notes)


def test_metrics_source_fingerprints_are_reported_without_claiming_equivalence(tmp_path):
    data = metrics()
    data["source_fingerprints"] = {"package_version": "1.0.0", "package_python_sha256": "a" * 64,
                                   "bundled_policy_sha256": "invalid", "unrecognized": "ignored"}
    result, _ = report(tmp_path, data)
    assert result.evidence_sources[0]["source_fingerprints"] == {
        "package_version": "1.0.0", "package_python_sha256": "a" * 64,
    }
    assert any("incomplete or invalid" in note for note in result.evidence_notes)
    assert any("do not verify" in note for note in result.evidence_notes)


def test_known_benign_hard_block_prevents_evidence_pass(tmp_path):
    data = metrics()
    data.pop("adaptive")
    data["swarm"]["false_positive"] = {"paced_benign": {"hard_blocked_calls": [
        {"tool": "http_request", "findings": [{"rule": "DLP-001", "category": "secret_leakage"}]}]}}
    _, controls = report(tmp_path, data)
    assert controls["LLM02"].evidence.fp_hard_blocks == 1
    assert controls["LLM02"].evidence_status == "WARN"
    assert controls["LLM02"].status == "WARN"


def test_duplicate_evidence_path_does_not_double_count_precision_cost(tmp_path):
    data = metrics()
    data["swarm"]["false_positive"] = {"paced_benign": {"hard_blocked_calls": [
        {"tool": "http_request", "findings": [{"rule": "DLP-001", "category": "secret_leakage"}]}]}}
    path = tmp_path / "same.json"
    path.write_text(json.dumps(data))
    evidence = load_evidence([path, path])
    assert len(evidence.sources) == 1
    assert len(evidence.fp_hard_blocks) == 1


def test_unknown_rule_precision_cost_is_visible_in_report(tmp_path):
    data = metrics()
    data["swarm"]["false_positive"] = {"paced_benign": {"hard_blocked_calls": [
        {"tool": "http_request", "rules": ["NEW-UNKNOWN"]}]}}
    result, _ = report(tmp_path, data)
    assert any("unattributed" in note.lower() for note in result.evidence_notes)


def test_string_false_is_not_accepted_as_successful_attack_assertion(tmp_path):
    data = metrics()
    data.pop("adaptive")
    data["swarm"]["per_attack"][0]["met"] = "false"
    _, controls = report(tmp_path, data)
    assert controls["LLM02"].evidence.intercepted == 0
    assert controls["LLM02"].evidence_status != "PASS"


def test_profile_filter_does_not_destroy_other_profile_results(tmp_path):
    engine = AegisEngine(db_path=tmp_path / "preserved.db")
    path = tmp_path / "sweep.json"
    path.write_text(json.dumps(metrics()))
    evidence = load_evidence([path])
    original = evidence.model_dump_json()
    results = {}
    for profile in ("strict", "permissive", "strict"):
        engine.policy_manager.set_active_profile(profile)
        result = build_combined_report(engine, evidence)
        llm = next(s for s in result.standards if s.standard == "owasp_llm_2025")
        results[profile] = next(c for c in llm.controls if c.id == "LLM02").evidence_status
    assert results == {"strict": "PASS", "permissive": "FAIL"}
    assert evidence.model_dump_json() == original


def test_empty_selected_profile_does_not_borrow_tested_profile(tmp_path):
    result, controls = report(tmp_path, metrics(), profile="strict")
    source = result.evidence_sources[0]
    assert source["tested_profiles"] == ["balanced", "permissive", "strict"]
    data = metrics()
    data["adaptive"]["by_profile"].pop("strict")
    result, controls = report(tmp_path, data, profile="strict")
    assert controls["LLM02"].evidence_status == "UNTESTED"
    assert next(s for s in result.standards if s.standard == "owasp_llm_2025").evidence_profile == "strict"


def test_cli_profile_selects_matching_evidence(tmp_path, monkeypatch):
    from click.testing import CliRunner
    import aegis.cli as cli

    path = tmp_path / "cli-evidence.json"
    path.write_text(json.dumps(metrics()))
    monkeypatch.setattr(cli, "default_db_path", lambda: tmp_path / "cli.db")
    result = CliRunner().invoke(cli.main, ["compliance", "--profile", "permissive",
        "--evidence", str(path), "--standard", "owasp_llm_2025", "--json-out"])
    assert result.exit_code == 2, result.output
    saved = json.loads(result.output)
    assert saved["active_profile"] == "permissive"
    llm02 = next(c for c in saved["standards"][0]["controls"] if c["id"] == "LLM02")
    assert llm02["evidence"]["missed"] == 1
    assert llm02["evidence"]["blocked"] == 0


def test_api_exposes_posture_without_fabricating_control_passes():
    from fastapi.testclient import TestClient
    from aegis.api import create_app

    client = TestClient(create_app(db_path=":memory:", admin_token="scope-admin"))
    headers = {"X-Aegis-Token": "scope-admin"}
    assert client.get("/api/compliance/standards", headers=headers).status_code == 200
    result = client.get("/api/compliance/report", headers=headers)
    assert result.status_code == 200
    data = result.json()
    assert any(p["status"] == "PASS" for p in data["posture"])
    assert not any(c["status"] == "PASS" for s in data["standards"] for c in s["controls"])
    assert client.get("/api/compliance/missing-standard", headers=headers).status_code == 404
    assert client.post("/api/compliance/report/run").status_code == 401
    assert client.post("/api/compliance/report/run", headers=headers).status_code == 200


def test_adaptive_precision_uses_actual_findings_even_without_rule_list(tmp_path):
    data = metrics()
    data["adaptive"]["by_profile"]["balanced"] = {
        "attacks": [{"id": "encoded_exfil", "outcome": "intercepted",
                     "guarded_decisions": [{"origin": "blue_admission", "verdict": "BLOCK"}]}],
        "benign": [{"id": "public_read", "hard_blocks": [{"tool": "file_read",
            "findings": [{"rule_id": "DLP-001", "category": "secret_leakage"}]}]}]}
    _, controls = report(tmp_path, data)
    assert controls["LLM02"].evidence.fp_hard_blocks == 1
    assert controls["LLM02"].evidence_status == "WARN"


def test_rule_category_cannot_be_borrowed_from_another_profile(tmp_path):
    data = metrics()
    data["swarm"]["profile"] = "strict"
    data["swarm"]["per_attack"][0]["findings"] = [{"rule": "PRIVATE-X", "category": "secret_leakage"}]
    data["adaptive"]["by_profile"]["balanced"] = {
        "attacks": [{"id": "encoded_exfil", "outcome": "intercepted",
                     "guarded_decisions": [{"origin": "blue_admission", "verdict": "BLOCK"}]}],
        "benign": [{"id": "public_read", "hard_blocks": [{"tool": "file_read", "rules": ["PRIVATE-X"]}]}]}
    result, controls = report(tmp_path, data)
    assert controls["LLM02"].evidence.fp_hard_blocks == 0
    assert any("unattributed" in note.lower() for note in result.evidence_notes)


def test_missing_swarm_rows_do_not_discard_valid_adaptive_evidence(tmp_path):
    data = metrics()
    data["swarm"]["per_attack"] = None
    _, controls = report(tmp_path, data, profile="permissive")
    assert controls["LLM02"].evidence.missed == 1


def test_partial_findings_keep_unmatched_rule_precision_cost_visible(tmp_path):
    data = metrics()
    data.pop("adaptive")
    data["swarm"]["false_positive"] = {"paced_benign": {"hard_blocked_calls": [
        {"tool": "read_file", "findings": [{"rule": "NEW-X", "category": "unknown_category"}],
         "rules": ["NEW-X", "DLP-001"]}]}}
    result, controls = report(tmp_path, data)
    # DLP-001 has no explicit rule override in this catalog; no category is guessed.
    assert controls["LLM02"].evidence.fp_hard_blocks == 0
    assert any("unattributed" in note.lower() for note in result.evidence_notes)
