"""The model agents, against a fake OpenAI-compatible server run here: no real
model, no key, no cost. What matters to the honeypot: the answer comes back
whole, a model's note about empty output becomes empty output, and a failure
is an empty answer the pipeline can fall back from -- never an exception."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agent_manager import cloud_agent, ollama_support


class FakeModel:
    """Answers each POST with the next queued reply; records what was asked."""

    def __init__(self):
        self.replies, self.requests = [], []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                status, body = fake.replies.pop(0) if fake.replies else (404, {})
                self._send(status, json.dumps(body).encode(), "application/json")

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append({"path": self.path, "auth": self.headers.get("Authorization"),
                                      "body": body})
                status, reply = fake.replies.pop(0)
                if body.get("stream"):
                    chunks = "".join(
                        "data: " + json.dumps({"id": "x", "object": "chat.completion.chunk", "created": 0,
                                               "model": "m", "choices": [{"index": 0, "delta": {"content": c},
                                                                          "finish_reason": None}]}) + "\n\n"
                        for c in reply) + "data: [DONE]\n\n"
                    self._send(status, chunks.encode(), "text/event-stream")
                else:
                    self._send(status, json.dumps(reply).encode(), "application/json")

            def _send(self, status, data, kind):
                self.send_response(status)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02},
                         daemon=True).start()

    def close(self):
        if self.server.socket.fileno() != -1:
            self.server.shutdown()
            self.server.server_close()     # refused, not a hang, for the dead-endpoint test


@pytest.fixture
def model(monkeypatch):
    for k in ("API_KEY", "API_KEY_1", "API_KEY_2", "API_KEY_3", cloud_agent.CLOUD_API_KEY_ENV):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("API_KEY_1", "key-one")
    monkeypatch.setenv("API_KEY_2", "key-two")
    monkeypatch.setattr(cloud_agent.time, "sleep", lambda s: None)     # retries without waiting
    fake = FakeModel()
    yield fake
    fake.close()


def _agent(fake):
    return cloud_agent.CloudAgent("test", "m", base_url=fake.url + "/v1")


def test_a_streamed_answer_comes_back_whole(model):
    model.replies.append((200, ["Linux web-01 ", "5.4.0-216-generic ", "x86_64\n"]))
    assert _agent(model).send("you are bash", "uname -a") == "Linux web-01 5.4.0-216-generic x86_64"
    req = model.requests[0]
    assert req["path"] == "/v1/chat/completions" and req["auth"] == "Bearer key-one"
    assert [m["role"] for m in req["body"]["messages"]] == ["system", "user"]
    assert req["body"]["messages"][1]["content"] == "uname -a"


@pytest.mark.parametrize("note", ["(no output)", "<empty response - command succeeded>", "[nothing]"])
def test_a_note_about_empty_output_is_empty_output(model, note):
    model.replies.append((200, [note]))
    assert _agent(model).send("s", "rm -f /tmp/x") == ""


def test_real_output_in_brackets_is_kept(model):
    model.replies.append((200, ["(standard input): no such file"]))
    assert _agent(model).send("s", "cmd") == "(standard input): no such file"


def test_a_dead_endpoint_is_an_empty_answer_not_an_exception(model, monkeypatch):
    agent = _agent(model)
    model.close()
    agent.client = agent.client.with_options(max_retries=0, timeout=2)
    assert agent.send("s", "ls") == ""


def test_no_key_is_said_at_start_not_at_the_first_attacker(monkeypatch):
    for k in ("API_KEY", "API_KEY_1", cloud_agent.CLOUD_API_KEY_ENV):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(EnvironmentError, match="No API key"):
        cloud_agent.CloudAgent("test", "m", base_url="http://127.0.0.1:9/v1")


def _completion(text, **usage):
    return {"model": "m", "choices": [{"message": {"content": text}}], "usage": usage or None}


def test_a_key_out_of_quota_rotates_to_the_next(model):
    model.replies += [(429, {"error": {"message": "insufficient_quota"}}),
                      (200, _completion("hello", prompt_tokens=5, completion_tokens=1, total_tokens=6))]
    text, usage = _agent(model).send_with_usage("s", "echo hello")
    assert text == "hello" and usage["total_tokens"] == 6
    assert [r["auth"] for r in model.requests] == ["Bearer key-one", "Bearer key-two"]


def test_a_flaky_proxy_is_retried_and_its_wait_is_not_latency(model):
    model.replies += [(502, {}), (502, {}), (200, _completion("ok", total_tokens=2))]
    agent = _agent(model)
    assert agent.send_with_usage("s", "id")[0] == "ok"
    assert len(model.requests) == 3 and agent.last_request_ms is not None


def test_a_proxy_that_never_recovers_is_marked_not_blank(model):
    """A blank would be scored as the model's real answer; the marker is findable."""
    model.replies += [(502, {})] * 6
    text, usage = _agent(model).send_with_usage("s", "id")
    assert text == "[cloud error: HTTP 502]" and usage is None


def test_a_rejected_request_is_not_retried(model):
    model.replies.append((400, {"error": {"message": "bad model"}}))
    assert _agent(model).send_with_usage("s", "id") == ("", None)
    assert len(model.requests) == 1


def test_deepseek_cost_is_computed_from_its_published_rates(model):
    model.replies.append((200, {"model": "deepseek-v4-flash", "choices": [{"message": {"content": "x"}}],
                                "usage": {"prompt_cache_hit_tokens": 1_000_000, "prompt_cache_miss_tokens": 0,
                                          "completion_tokens": 1_000_000, "total_tokens": 2_000_000}}))
    _, usage = _agent(model).send_with_usage("s", "id")
    rates = cloud_agent.DEEPSEEK_PRICING["deepseek-v4-flash"]
    assert usage["cost"] == pytest.approx(rates["cache_hit"] + rates["output"])


# ── Ollama ───────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw,expected", [
    (None, "http://127.0.0.1:11434"),
    ("10.0.0.5:11434", "http://10.0.0.5:11434"),
    ("http://gpu-box:11434/v1/", "http://gpu-box:11434"),
])
def test_ollama_host_accepts_every_way_it_is_written(monkeypatch, raw, expected):
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    assert ollama_support.host(raw) == expected


def test_ollama_says_what_to_do_when_down_or_missing_the_model(model):
    assert "not answering" in ollama_support.check("http://127.0.0.1:9", "qwen2.5:7b")
    model.replies.append((200, {"models": [{"name": "qwen2.5:latest"}]}))
    assert "ollama pull llama3" in ollama_support.check(model.url, "llama3")
    model.replies.append((200, {"models": [{"name": "qwen2.5:latest"}]}))
    assert ollama_support.check(model.url, "qwen2.5") is None       # :latest is implied
