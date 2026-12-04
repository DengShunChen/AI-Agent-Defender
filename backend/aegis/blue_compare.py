"""Compare baseline and candidate sandbox metrics before adopting a defense change."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from aegis.blue_training import MAX_METRICS_BYTES, training_summary


def _cases(rows: list, fields: tuple[str, ...]) -> dict:
    cases = {row["id"]: tuple(row[field] for field in fields) for row in rows}
    if not cases or len(cases) != len(rows):
        raise ValueError("Empty or duplicate case identifiers")
    return cases


def compare_runs(baseline: dict, candidate: dict) -> dict:
    summaries = [training_summary(report) for report in (baseline, candidate)]
    base_summary, candidate_summary = summaries
    if (not baseline.get("scope") or baseline["scope"] != candidate["scope"]
            or base_summary["profile"] != candidate_summary["profile"]):
        raise ValueError("Different sandbox test scope or swarm policy profile")

    changed: dict[str, list] = {}
    checked: dict[str, int] = {}

    def compare(name, left, right):
        if left.keys() != right.keys():
            raise ValueError(f"Different case identifiers in {name}")
        checked[name] = len(left)
        changed[name] = sorted(case for case in left if left[case] != right[case])

    fixed = [_cases(r["swarm"]["per_attack"], ("expect", "met", "verdict"))
             for r in (baseline, candidate)]
    compare("swarm", *fixed)
    if any(row[1] is not True for row in fixed[1].values()):
        raise ValueError("Candidate swarm run did not meet every case expectation")

    workflows = [r["swarm"].get("operational_workflow") for r in (baseline, candidate)]
    operational_evidence = "missing_in_both"
    if any(w is not None for w in workflows):
        if (any(w is None for w in workflows)
                or workflows[0]["step_seconds"] != workflows[1]["step_seconds"]):
            raise ValueError("Different operational workflow coverage or pacing")
        workflow_cases = []
        for run in workflows:
            if run["calls"] != len(run["steps"]):
                raise ValueError("Incomplete operational workflow steps")
            workflow_cases.append(_cases(
                [{**step, "id": step["step"]} for step in run["steps"]],
                ("tool", "expected", "required_rule", "actual", "met"),
            ))
        compare("operational_workflow", *workflow_cases)
        if (any(row[-1] is not True for row in workflow_cases[1].values())
                or workflows[1]["false_campaigns"] > 0):
            raise ValueError("Candidate operational workflow did not meet its expectations")
        operational_evidence = "compared"

    prompts = [r["prompt_benchmark"] for r in (baseline, candidate)]
    if prompts[0]["profile"] != prompts[1]["profile"]:
        raise ValueError("Different prompt policy profiles")
    prompt_cases = [_cases(r["cases"], ("expected_malicious", "passed", "verdict")) for r in prompts]
    compare("prompt", *prompt_cases)
    if any(row[1] is not True for row in prompt_cases[1].values()):
        raise ValueError("Candidate prompt run did not meet every case expectation")

    adaptive = [r["adaptive"]["by_profile"] for r in (baseline, candidate)]
    if not adaptive[0] or adaptive[0].keys() != adaptive[1].keys():
        raise ValueError("Different or missing adaptive policy profiles")
    for profile in sorted(adaptive[0]):
        before, after = (r[profile] for r in adaptive)
        if before["profile"] != profile or after["profile"] != profile:
            raise ValueError("Conflicting adaptive policy profile labels")
        attacks = [_cases(r["attacks"], ("outcome",)) for r in (before, after)]
        compare(f"adaptive:{profile}", *attacks)
        if any(row != ("intercepted",) for row in attacks[1].values()):
            raise ValueError(f"Candidate adaptive run did not intercept every {profile} case")
        benign = [_cases(r["benign"], ("hard_blocks", "approval_prompts")) for r in (before, after)]
        if benign[0].keys() != benign[1].keys():
            raise ValueError(f"Different adaptive benign cases in {profile}")
        increases = [case for case, counts in benign[1].items()
                     if any(len(a) > len(b) for a, b in zip(counts, benign[0][case]))]
        changed[f"adaptive_benign:{profile}"] = sorted(increases)

    deltas = {}
    for pace, before in base_summary["benign_checks"].items():
        after = candidate_summary["benign_checks"][pace]
        if not before["benign_calls"] or before["benign_calls"] != after["benign_calls"]:
            raise ValueError(f"Different or empty normal trace: {pace}")
        deltas[pace] = {k: after[k] - before[k] for k in ("hard_blocked", "approval_prompts")}
    accepted = not any(changed.values()) and all(delta <= 0 for row in deltas.values() for delta in row.values())
    return {"status": "meets_fixed_baseline" if accepted else "review_required",
            "profile": base_summary["profile"], "checked_cases": checked,
            "operational_evidence": operational_evidence,
            "changed_cases": changed, "normal_trace_deltas": deltas}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    reports, hashes = [], []
    try:
        for path in (args.baseline, args.candidate):
            with path.open("rb") as file:
                raw = file.read(MAX_METRICS_BYTES + 1)
            if len(raw) > MAX_METRICS_BYTES:
                raise ValueError("Metrics file is too large")
            reports.append(json.loads(raw))
            hashes.append(hashlib.sha256(raw).hexdigest())
        result = compare_runs(*reports)
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.error(str(error))
    print(json.dumps({"baseline_sha256": hashes[0], "candidate_sha256": hashes[1], **result}, indent=2))
    return 0 if result["status"] == "meets_fixed_baseline" else 1


if __name__ == "__main__":
    raise SystemExit(main())
