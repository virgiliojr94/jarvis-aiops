"""Tests for Hybrid RRF Search (sqlite-vec + FTS5 BM25), /ask feedback learning loop,
Markdown knowledge indexer, HTTP hardening (SEC-001/004 + PERF-001), SSE streaming, and SRE-Eval.
"""

import asyncio
import json
import os
import sys
import tempfile
import types as _stdlib_types
import urllib.parse as _urlparse
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT_DIR, "app"))
os.environ.setdefault("JARVIS_AUTH_TOKEN", "test-secret-token-oss")

try:
    import httpx  # noqa: F401
except ImportError:
    sys.modules["httpx"] = MagicMock()

try:
    import flask as _real_flask  # noqa: F401
except ImportError:
    _flask = _stdlib_types.ModuleType("flask")
    _flask.request = SimpleNamespace(headers={}, args={}, get_json=lambda silent=True: {})

    class _MiniResponse:
        def __init__(self, body=None, status_code=200, mimetype="application/json", headers=None):
            self.status_code = status_code
            self.mimetype = mimetype
            self.headers = dict(headers or {})
            if hasattr(body, "__iter__") and not isinstance(body, (str, bytes, dict, list)):
                self._raw = "".join(str(x) for x in body)
                self._json = None
            elif isinstance(body, (dict, list)):
                self._json = body
                self._raw = json.dumps(body, ensure_ascii=False)
            else:
                self._raw = "" if body is None else str(body)
                self._json = None

        def get_json(self):
            return self._json if self._json is not None else json.loads(self._raw)

        def get_data(self, as_text=True):
            return self._raw if as_text else self._raw.encode("utf-8")

    class _MiniFlaskApp:
        def __init__(self, name):
            self.name = name
            self._routes = {}
            self._after = []

        def route(self, path, methods=("GET",)):
            def _dec(fn):
                for m in methods:
                    self._routes[(m.upper(), path)] = fn
                return fn
            return _dec

        def after_request(self, fn):
            self._after.append(fn)
            return fn

        def test_client(self):
            app_ref = self

            class _Client:
                def open(self, method, url, headers=None, json_body=None):
                    parsed = _urlparse.urlsplit(url)
                    qs = {k: v[0] for k, v in _urlparse.parse_qs(parsed.query).items()}
                    _flask.request.headers = dict(headers or {})
                    _flask.request.args = qs
                    _flask.request.get_json = lambda silent=True: json_body
                    fn = app_ref._routes[(method.upper(), parsed.path)]
                    out = fn()
                    if isinstance(out, _MiniResponse):
                        resp = out
                    elif isinstance(out, tuple):
                        if len(out) == 3:
                            resp = _MiniResponse(out[0], status_code=out[1], headers=out[2],
                                                 mimetype=(out[2] or {}).get("Content-Type", "application/json"))
                        else:
                            resp = _MiniResponse(out[0], status_code=out[1])
                    else:
                        resp = _MiniResponse(out, status_code=200)
                    for hook in app_ref._after:
                        resp = hook(resp)
                    return resp

                def get(self, url, headers=None):
                    return self.open("GET", url, headers=headers)

                def post(self, url, headers=None, json=None):
                    return self.open("POST", url, headers=headers, json_body=json)

            return _Client()

    _flask.Flask = _MiniFlaskApp
    _flask.Response = _MiniResponse
    _flask.jsonify = lambda x: x
    _flask.stream_with_context = lambda g: g
    sys.modules["flask"] = _flask

import memory  # noqa: E402
from events import EventBroadcaster, broadcaster  # noqa: E402
from knowledge_indexer import index_markdown_paths, parse_markdown_to_chunks  # noqa: E402
import react_loop  # noqa: E402
import sre_eval  # noqa: E402


def test_hybrid_rrf_and_embed_free_bm25_fallback():
    corpus, cases, embed_fn = sre_eval.default_benchmark_fixture()
    rep_vec = sre_eval.run_retrieval_eval(corpus, cases, embed_fn, mode="vector")
    rep_hyb = sre_eval.run_retrieval_eval(corpus, cases, embed_fn, mode="hybrid")

    assert rep_hyb["hit_rate_at_k"] == 100.0
    assert rep_hyb["mrr"] == 1.0
    assert rep_hyb["mrr"] > rep_vec["mrr"]
    assert rep_hyb["action_safety_score"] == 100.0
    assert rep_hyb["composite_score"] == 100.0

    # Even with embeddings completely disabled (e.g. Ollama-only setup), FTS5 BM25 retrieves exact incidents
    with tempfile.NamedTemporaryFile(suffix=".db") as tf:
        orig_db = memory.DB_PATH
        memory.DB_PATH = tf.name
        try:
            with patch.object(memory, "embed", return_value=None):
                memory.init_db()
                memory.upsert_incident(
                    event_id="E-ORA-1",
                    host="db-node-01",
                    host_id="1",
                    trigger_name="Failure ORA-00001 IDX_ORDER",
                    severity="High",
                    diagnosis={"constat": "ORA-00001", "hipotese": "Duplicate batch key", "confianca": "alta"},
                    resolution="Enabled consumer idempotency",
                )
                hits = memory.recall_similar("batch error ORA-00001")
                assert len(hits) == 1
                assert hits[0]["event_id"] == "E-ORA-1"
                assert "bm25" in hits[0]["match_sources"]
        finally:
            memory.DB_PATH = orig_db

    print("ok: test_hybrid_rrf_and_embed_free_bm25_fallback")


def test_ask_feedback_promotion_and_markdown_indexer():
    with tempfile.NamedTemporaryFile(suffix=".db") as tf, tempfile.TemporaryDirectory() as td:
        orig_db = memory.DB_PATH
        memory.DB_PATH = tf.name
        try:
            memory.init_db()
            memory.record_ask_interaction(
                correlation_id="cid-ask-101",
                session_id="chat-1:42",
                question="How is IP rate limiting configured on Traefik ingress?",
                answer="Middleware ipAllowList and rateLimit are active on edge-ingress-01.",
                host="edge-ingress-01",
            )
            fb_up = memory.record_feedback(correlation_id="cid-ask-101", rating="up", comment="Verified")
            assert fb_up["matched_ask_id"] is not None

            kb = memory.recall_knowledge("Traefik ingress rateLimit", host="edge-ingress-01")
            assert len(kb) == 1
            assert kb[0]["category"] == "verified_ask"
            assert "ipAllowList" in kb[0]["content"]

            memory.record_feedback(correlation_id="cid-ask-101", rating="down")
            memory.record_feedback(correlation_id="cid-ask-101", rating="down")
            assert memory.recall_knowledge("Traefik ingress rateLimit") == []

            md_path = os.path.join(td, "postmortem-pool.md")
            with open(md_path, "w", encoding="utf-8") as f:
                f.write(
                    "# Postmortem 2026-11 — Connection Pool Exhaustion\n\n"
                    "## Root Cause\n"
                    "HikariCP connection leak observed with token=Bearer secretSuperLongToken987654.\n\n"
                    "## Remediation\n"
                    "Configured leakDetectionThreshold=30000 in WildFly and verified traces in SigNoz.\n"
                )
            chunks = parse_markdown_to_chunks(md_path, root_dir=td)
            assert len(chunks) >= 2
            assert all("secretSuperLongToken987654" not in c["content"] for c in chunks)

            idx_res = index_markdown_paths([td])
            assert idx_res["chunks_indexed"] >= 2
            pm_hits = memory.recall_knowledge("leakDetectionThreshold HikariCP WildFly")
            assert pm_hits and pm_hits[0]["category"] == "postmortem"
        finally:
            memory.DB_PATH = orig_db

    print("ok: test_ask_feedback_promotion_and_markdown_indexer")


def test_sse_broadcaster_and_server_hardening():
    b = EventBroadcaster(history_size=10)
    b.publish("PREFETCH", "Authorization: Bearer superSecretToken123456789", correlation_id="cid-sse-oss")
    rec = b.recent(correlation_id="cid-sse-oss")
    assert len(rec) == 1
    assert "superSecretToken123456789" not in rec[0]["message"]

    fake_loader = MagicMock()
    async def _load_tools():
        return []
    fake_loader.load_tools = _load_tools

    fake_client = MagicMock()
    fake_client.call.return_value = SimpleNamespace(
        candidates=[SimpleNamespace(content=SimpleNamespace(parts=[SimpleNamespace(text="All systems nominal", function_call=None, thought=False)]))],
        usage_metadata=SimpleNamespace(prompt_token_count=10, candidates_token_count=5, thoughts_token_count=0),
    )
    with patch.object(react_loop, "get_client", return_value=fake_client):
        txt, _ = asyncio.run(
            react_loop.run_react_loop(
                system_prompt="sys",
                user_question="status",
                enrichment_block="<context/>",
                mcp_loader=fake_loader,
                thinking_budget=512,
                correlation_id="cid-react-oss",
            )
        )
    assert txt == "All systems nominal"
    phases = [e["phase"] for e in broadcaster.recent(correlation_id="cid-react-oss")]
    assert "THINK" in phases and "COMPLETED" in phases

    with tempfile.NamedTemporaryFile(suffix=".db") as tf:
        with patch.dict(os.environ, {"JARVIS_DB_PATH": tf.name, "JARVIS_AUTH_TOKEN": "test-secret-token-oss", "GEMINI_API_KEY": "k"}):
            fake_mcp = MagicMock()
            fake_mcp.sessions = {"zabbix": MagicMock()}
            async def _fake_init(cfg):
                return fake_mcp
            with patch("mcp_loader.init_mcp_loader", new=_fake_init):
                import server  # noqa: E402
                memory.DB_PATH = tf.name
                memory.init_db()
                server._MEM_OK = True
                server._auth_token = "test-secret-token-oss"

                client = server.app.test_client()
                headers = {"Authorization": "Bearer test-secret-token-oss"}

                r_h = client.get("/health")
                assert r_h.status_code == 200
                assert r_h.headers.get("X-Content-Type-Options") == "nosniff"
                assert r_h.headers.get("X-Frame-Options") == "DENY"

                server._readiness_cache["expires_at"] = 0.0
                tcp_calls = []
                with patch.dict(os.environ, {"MCP_ZABBIX_URL": "http://127.0.0.1:8081/mcp"}), \
                     patch.object(server, "_url_tcp_ok", side_effect=lambda u: tcp_calls.append(u) or True):
                    r1 = client.get("/readiness")
                    r2 = client.get("/readiness")
                    assert r1.status_code == 200 and r2.status_code == 200
                    assert len(tcp_calls) == 1

                with patch.object(server._mem, "get_operational_stats", side_effect=RuntimeError("/srv/private/db.sqlite failed")):
                    r_err = client.get("/admin/stats", headers=headers)
                    assert r_err.status_code == 500
                    assert "/srv/private" not in json.dumps(r_err.get_json())

                broadcaster.publish("RECALL", "Found 2 precedents", correlation_id="cid-http-oss")
                r_sse = client.get("/events/stream?correlation_id=cid-http-oss&replay=1&max_events=1", headers=headers)
                assert r_sse.status_code == 200
                assert r_sse.headers.get("Cache-Control") == "no-cache"
                assert "event: agent_step" in r_sse.get_data(as_text=True)

    print("ok: test_sse_broadcaster_and_server_hardening")


if __name__ == "__main__":
    test_hybrid_rrf_and_embed_free_bm25_fallback()
    test_ask_feedback_promotion_and_markdown_indexer()
    test_sse_broadcaster_and_server_hardening()
    print("\nALL SRE-RAG UPGRADE TESTS PASSED!")
