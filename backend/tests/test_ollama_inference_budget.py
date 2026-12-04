"""Budgeted local red model requests; no real model or generated code is executed."""

import pytest

from aegis import ollama_red


def test_selected_endpoint_and_budget_are_sent_without_tools(monkeypatch):
    captured = {}
    def post(url, payload, timeout):
        captured.update(url=url, payload=payload, timeout=timeout)
        return {"done": True, "message": {"content": "test code text"}}
    monkeypatch.setattr(ollama_red, "_post", post)
    assert ollama_red.ollama_chat("http://127.0.0.1:11435", "chosen-model", [],
        context_size=4096, max_output_tokens=512, think=False, timeout=180) == "test code text"
    assert captured["url"] == "http://127.0.0.1:11435/api/chat"
    assert captured["payload"]["model"] == "chosen-model"
    assert captured["payload"]["think"] is False
    assert captured["payload"]["options"]["num_ctx"] == 4096
    assert captured["payload"]["options"]["num_predict"] == 512
    assert "tools" not in captured["payload"]


def test_unspecified_options_preserve_service_thinking_default(monkeypatch):
    captured = {}
    def post(url, payload, timeout):
        captured.update(payload)
        return {"done": True, "message": {"content": "ok"}}
    monkeypatch.setattr(ollama_red, "_post", post)
    ollama_red.ollama_chat("http://127.0.0.1:11435", "chosen-model", [])
    assert "think" not in captured
    assert "num_predict" not in captured["options"]
    assert captured["options"]["num_ctx"] == 16384


@pytest.mark.parametrize("reply", [
    {"done": True, "message": {"content": ""}},
    {"done": True, "message": {"content": "  "}},
    {"done": True, "message": {"thinking": "not an executable answer"}},
    {"done": False, "message": {"content": "partial"}},
    {"message": {"content": "missing completion flag"}},
])
def test_empty_or_incomplete_replies_are_generation_errors(monkeypatch, reply):
    monkeypatch.setattr(ollama_red, "_post", lambda *args: reply)
    with pytest.raises(ollama_red.GeneratorError):
        ollama_red.ollama_chat("http://127.0.0.1:11435", "chosen-model", [])


@pytest.mark.parametrize("context,tokens", [(1, 512), (65536, 512), (True, 512), (4096, 0), (4096, 100000)])
def test_invalid_inference_budgets_never_contact_the_model(monkeypatch, context, tokens):
    called = []
    monkeypatch.setattr(ollama_red, "_post", lambda *args: called.append(1))
    with pytest.raises(ValueError):
        ollama_red.ollama_chat("http://127.0.0.1:11435", "chosen-model", [],
                              context_size=context, max_output_tokens=tokens)
    assert not called


def test_streaming_ndjson_accumulates_content_and_ignores_thinking(monkeypatch):
    import io
    import json

    frames = [
        {"message": {"content": "", "thinking": "step 1 "}, "done": False},
        {"message": {"content": "```python\n"}, "done": False},
        {"message": {"content": "rpc('red-1', 'list_files')\n```"}, "done": False},
        {"message": {"content": ""}, "done": True, "done_reason": "stop"},
    ]
    body = "".join(json.dumps(f) + "\n" for f in frames).encode("utf-8")

    class _FakeResp(io.BytesIO):
        def __enter__(self):
            return self
        def __exit__(self, *args):
            self.close()

    captured = {}
    def fake_open(req, timeout=0):
        captured["payload"] = json.loads(req.data.decode("utf-8"))
        return _FakeResp(body)

    monkeypatch.setattr(ollama_red._OPENER, "open", fake_open)
    out = ollama_red.ollama_chat("http://127.0.0.1:11435", "chosen-model", [],
                                 context_size=8192, max_output_tokens=4096, think=False, stream=True)
    assert "rpc('red-1', 'list_files')" in out
    assert captured["payload"]["stream"] is True


def test_thinking_exhaustion_is_explicit_generator_error(monkeypatch):
    monkeypatch.setattr(ollama_red, "_post", lambda *args: {
        "done": True, "done_reason": "length",
        "message": {"content": "", "thinking": "all tokens spent thinking"},
    })
    with pytest.raises(ollama_red.GeneratorError, match="model_reply_exhausted_in_thinking"):
        ollama_red.ollama_chat("http://127.0.0.1:11435", "chosen-model", [], max_output_tokens=512)

