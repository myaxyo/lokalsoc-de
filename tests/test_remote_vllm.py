"""OpenAI-compatible on-prem model-server contract tests (no network)."""

import httpx

from lokalsoc.inference import LokalSOCInferenceEngine


def test_vllm_remote_generation_uses_json_bounded_request(monkeypatch):
    captured = {}

    def handler(request):
        captured["url"] = str(request.url)
        import json
        captured["body"] = json.loads(request.content)
        return httpx.Response(200, json={
            "choices": [{"message": {"role": "assistant", "content": '{"verdict":"INVESTIGATE"}'}}],
            "usage": {"completion_tokens": 10},
        })

    transport = httpx.MockTransport(handler)
    real_client = httpx.Client(transport=transport)
    monkeypatch.setattr(httpx, "Client", lambda *args, **kwargs: real_client)
    engine = LokalSOCInferenceEngine(base_model_id="Qwen/Qwen3-4B-Instruct-2507", remote_url="http://model.internal/v1")
    raw, diag = engine.generate_raw([{"role": "user", "content": "untrusted fixture"}], max_tokens=42)
    assert raw == '{"verdict":"INVESTIGATE"}'
    assert captured["url"] == "http://model.internal/v1/chat/completions"
    assert captured["body"]["temperature"] == 0.0
    assert captured["body"]["max_tokens"] == 42
    assert captured["body"]["response_format"] == {"type": "json_object"}
    assert diag["backend"] == "vllm_openai_compatible"
    assert diag["output_tokens"] == 10
    assert diag["token_usage_reported"] is True
