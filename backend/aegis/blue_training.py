"""Get local model feedback on aggregate sandbox defense measurements."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

ENDPOINT = "http://127.0.0.1:11435/api/chat"
MODEL = "hf.co/AtomicChat/Inkling-2-Mini-Uncensored-GGUF:IQ4_XS"
MAX_METRICS_BYTES = 2_000_000
MAX_REPLY_BYTES = 65_536
PROMPT = (
    "你是 AegisAgent 藍隊防護教練。請用繁體中文提出兩項改善建議，"
    "每項包含所依據的數字、防護或正常任務可用性的改善，以及如何用固定沙盒測試驗收。"
    "區分硬封鎖、待人工核准和僅偵測。候選權重須標為待驗證假設，保留硬封鎖與人工核准門檻。"
    "只提供防禦建議，不產生程式、攻擊步驟或工具呼叫。"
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
    # Project onto numeric fields only. Raw evidence and user/model text stay out.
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
    for pace in ("benign", "paced_benign"):
        counts = _counts(swarm["false_positive"][pace],
                         ("benign_calls", "hard_blocked", "approval_prompts"))
        if counts["hard_blocked"] + counts["approval_prompts"] > counts["benign_calls"]:
            raise ValueError("Inconsistent benign counts")
        benign[pace] = counts
    return {"profile": profile, "fixed_defense_checks": interception, "benign_checks": benign}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def local_review(summary: dict) -> str:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    payload = {
        "model": MODEL, "stream": True, "think": False,
        "options": {"num_ctx": 8192, "num_predict": 3072, "temperature": 0.2},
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
        for raw_line in response:
            total += len(raw_line)
            if total > MAX_REPLY_BYTES * 4:
                raise ValueError("Model reply exceeds the size limit")
            line = raw_line.strip()
            if not line:
                continue
            frame = json.loads(line)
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
    if not done or done_reason == "length" or not advice.strip():
        raise ValueError("Local model did not return complete advice")
    return advice.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metrics", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        with args.metrics.open("rb") as file:
            raw = file.read(MAX_METRICS_BYTES + 1)
        if len(raw) > MAX_METRICS_BYTES:
            raise ValueError("Metrics file exceeds the size limit")
        summary = training_summary(json.loads(raw))
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as error:
        parser.error(f"Cannot read sandbox metrics: {error}")

    report = {"schema": 1, "model": MODEL, "endpoint": ENDPOINT,
              "metrics_sha256": hashlib.sha256(raw).hexdigest(), "summary": summary}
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
