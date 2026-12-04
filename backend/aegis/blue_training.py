"""Get local model feedback on aggregate sandbox defense measurements."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

ENDPOINT = "http://127.0.0.1:11434/api/chat"
MODEL = "inkling-2-mini-abliterated:latest"
MAX_METRICS_BYTES = 2_000_000
MAX_REPLY_BYTES = 65_536
MAX_STREAM_BYTES = 2_097_152
REVIEW_TOKEN_BUDGET = 4096
REVIEW_RULES = ("BEH-001", "BEH-002", "TAINT-003")
PROMPT = (
    "你是 AegisAgent 藍隊防護教練。請用繁體中文提出兩項改善建議，"
    "每項包含數字、待驗證假設及沙盒驗收方法。"
    "正常流程的兩種節奏是同一組呼叫，分開比較，不可相加。"
    "規則計數可重疊，只代表同次封鎖出現某規則。coverage 顯示逐次紀錄是否齊全。"
    "recorded_without_selected_rules 是已記錄而沒有上述三條規則的封鎖，不能當成缺少紀錄。"
    "固定防護情境是回歸驗收基準，逐項保留原本預期的硬封鎖、人工核准或偵測判斷。"
    "以降低正常流程的政策中斷為優先，不得把降低固定情境的硬封鎖數當作改善。"
    "沒有候選政策的比較實測，請勿推薦數字權重。"
    "若附候選對照，先判斷是否值得採用；正常流程中斷未減少時，保留基準設定。"
    "每項最多三句，直接寫建議。只提供防禦建議，不產生程式、攻擊步驟或工具呼叫。"
)


def _counts(section: dict, keys: tuple[str, ...]) -> dict[str, int]:
    result = {}
    for key in keys:
        value = section.get(key)
        if type(value) is not int or value < 0:
            raise ValueError(f"Invalid metrics count: {key}")
        result[key] = value
    return result


def training_summary(metrics: dict) -> dict:
    # Only aggregate numbers and fixed system labels leave the evidence file.
    if metrics.get("schema") != 2:
        raise ValueError("Expected sandbox metrics schema 2")
    swarm = metrics["swarm"]
    profile = swarm["profile"]
    if profile not in ("strict", "balanced", "permissive"):
        raise ValueError("Unrecognized policy profile")
    interception = _counts(swarm["interception"],
                           ("attacks", "hard_blocked", "approval_gated", "detected_only", "not_met"))
    if sum(v for k, v in interception.items() if k != "attacks") != interception["attacks"]:
        raise ValueError("Inconsistent attack counts")
    benign = {}
    rule_counts = {}
    coverage = {}
    for pace in ("benign", "paced_benign"):
        trace = swarm["false_positive"][pace]
        counts = _counts(trace,
                         ("benign_calls", "hard_blocked", "approval_prompts"))
        if counts["hard_blocked"] + counts["approval_prompts"] > counts["benign_calls"]:
            raise ValueError("Inconsistent benign counts")
        benign[pace] = counts
        rows = trace.get("hard_blocked_calls")
        valid_rows = isinstance(rows, list) and all(
            isinstance(row, dict) and row.get("verdict") in ("BLOCK", "output_blocked")
            and isinstance(row.get("rules"), list) for row in rows
        )
        complete = valid_rows and len(rows) == counts["hard_blocked"]
        coverage[pace] = {
            "complete": complete,
            "recorded_hard_blocks": len(rows) if valid_rows else None,
            "recorded_without_selected_rules": None,
        }
        if not complete:
            rule_counts[pace] = None
            continue
        rule_counts[pace] = {
            rule: sum(rule in row["rules"] for row in rows) for rule in REVIEW_RULES
        }
        coverage[pace]["recorded_without_selected_rules"] = sum(
            not any(rule in row["rules"] for rule in REVIEW_RULES) for row in rows
        )
    operational = swarm.get("operational_workflow")
    workflow = (_counts(operational, ("calls", "unexpected_verdicts", "false_campaigns"))
                if operational is not None else None)
    return {"profile": profile, "fixed_defense_checks": interception, "benign_checks": benign,
            "operational_workflow": workflow,
            "hard_blocks_with_selected_rules": rule_counts, "coverage": coverage}


def candidate_review_context(baseline: dict, candidate: dict) -> dict:
    from aegis.blue_compare import compare_runs

    fingerprints = baseline.get("source_fingerprints")
    if not fingerprints or fingerprints != candidate.get("source_fingerprints"):
        raise ValueError("Reference candidate needs the same recorded source fingerprints as its baseline")
    setting = candidate.get("reference_candidate") or {}
    if ("reference_candidate" in baseline or setting.get("setting") != "risk_weights.max_bonus"
            or any(type(setting.get(k)) not in (int, float) or not 0 <= setting[k] <= 0.5
                   for k in ("baseline", "candidate"))):
        raise ValueError("Expected a sandbox reference bonus candidate and an unmodified baseline")
    compared = compare_runs(baseline, candidate)
    return {
        "setting": "risk_weights.max_bonus", "baseline": setting["baseline"], "candidate": setting["candidate"],
        "fixed_baseline_status": compared["status"],
        "checked_cases": sum(compared["checked_cases"].values()),
        "changed_or_worse_cases": sum(map(len, compared["changed_cases"].values())),
        "normal_trace_deltas": compared["normal_trace_deltas"],
    }


def _read_metrics(path: Path) -> tuple[dict, str]:
    with path.open("rb") as file:
        raw = file.read(MAX_METRICS_BYTES + 1)
    if len(raw) > MAX_METRICS_BYTES:
        raise ValueError("Metrics file exceeds the size limit")
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_review(summary: dict) -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    payload = {
        "model": MODEL, "stream": True, "think": False,
        "options": {"num_ctx": 8192, "num_predict": REVIEW_TOKEN_BUDGET, "temperature": 0.2},
        "messages": [{"role": "system", "content": PROMPT},
                     {"role": "user", "content": json.dumps(summary, ensure_ascii=False)}],
    }
    request = urllib.request.Request(ENDPOINT, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
    total = 0
    parts: list[str] = []
    done = False
    done_reason = None
    with opener.open(request, timeout=240) as response:
        while total <= MAX_STREAM_BYTES:
            raw_line = response.readline(min(MAX_REPLY_BYTES + 1, MAX_STREAM_BYTES - total + 1))
            if not raw_line:
                break
            total += len(raw_line)
            if total > MAX_STREAM_BYTES or len(raw_line) > MAX_REPLY_BYTES:
                raise ValueError("Model reply exceeds the size limit")
            line = raw_line.strip()
            if not line:
                continue
            frame = json.loads(line)
            if not isinstance(frame, dict) or frame.get("error"):
                raise ValueError("Local model returned an invalid or error frame")
            piece = (frame.get("message") or {}).get("content")
            if isinstance(piece, str) and piece:
                parts.append(piece)
            if frame.get("done") is True:
                done = True
                done_reason = frame.get("done_reason")
                break
    advice = "".join(parts)
    if len(advice.encode("utf-8")) > MAX_REPLY_BYTES:
        raise ValueError("Model reply exceeds the size limit")
    if not done:
        raise ValueError("Model stream ended before its completion frame")
    if done_reason == "length":
        raise ValueError("Model exhausted its generation token budget")
    if not advice.strip():
        raise ValueError("Model completed without review text")
    return advice.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metrics", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--baseline", type=Path, help="original sandbox metrics for this reference candidate")
    # Accept older runbook commands. The installed Inkling is now the sole blue backend.
    parser.add_argument("--installed-inkling", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    try:
        metrics, digest = _read_metrics(args.metrics)
        summary = training_summary(metrics)
        baseline_digest = None
        if args.baseline:
            baseline, baseline_digest = _read_metrics(args.baseline)
            summary["reference_candidate_review"] = candidate_review_context(baseline, metrics)
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as error:
        parser.error(f"Cannot read sandbox metrics: {error}")

    report = {"schema": 1, "model": MODEL, "endpoint": ENDPOINT,
              "generation_token_budget": REVIEW_TOKEN_BUDGET,
              "metrics_sha256": digest,
              "prompt_sha256": hashlib.sha256(PROMPT.encode()).hexdigest(), "summary": summary}
    if baseline_digest is not None:
        report["baseline_metrics_sha256"] = baseline_digest
    try:
        report.update(status="review_pending", advice=local_review(summary))
    except (OSError, ValueError, AttributeError, TypeError) as error:
        report.update(status="model_unavailable", error=str(error))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("x", encoding="utf-8") as file:
        json.dump(report, file, ensure_ascii=False, indent=2)
        file.write("\n")
    print(f"{report['status']}: {args.out}", file=sys.stderr)
    return 0 if report["status"] == "review_pending" else 1


if __name__ == "__main__":
    sys.exit(main())
