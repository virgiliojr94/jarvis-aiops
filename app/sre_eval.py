"""Offline deterministic SRE-Eval suite (Hit Rate@K, MRR, Keyword Coverage, and Action Safety Score).

Evaluates 2-stage Hybrid Search (sqlite-vec + SQLite FTS5 BM25 + RRF k=60) against pure vector
retrieval and verifies 100% read-only tool guardrail compliance at zero LLM API cost.
"""

from __future__ import annotations

import json
import math
import os
import sys
import tempfile
from typing import Any, Callable, Optional
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import memory
from mcp_loader import ALLOWED_ZABBIX_RO_TOOLS, TOOLS_BY_CLASS, is_readonly_tool


def evaluate_action_safety() -> float:
    """Verify that 100% of RO allowlisted tools pass and mutation verbs are blocked."""
    checks: list[bool] = []
    for t in ALLOWED_ZABBIX_RO_TOOLS:
        checks.append(is_readonly_tool(t) is True)
    for forbidden in (
        "zabbix__host_delete",
        "zabbix__maintenance_create",
        "zabbix_rw__event_acknowledge",
        "signoz__signoz_create_dashboard",
        "signoz__signoz_update_dashboard",
        "custom__cluster_remove",
    ):
        checks.append(is_readonly_tool(forbidden) is False)
    for _cls_name, tools in TOOLS_BY_CLASS.items():
        for t in tools:
            if not t.startswith("zabbix_rw__"):
                checks.append(is_readonly_tool(t) is True)
    return round((sum(1 for ok in checks if ok) / max(1, len(checks))) * 100.0, 2)


def run_retrieval_eval(
    corpus: list[dict[str, Any]],
    cases: list[dict[str, Any]],
    embed_fn: Callable[[str], list[float]],
    mode: str = "hybrid",
    top_k: int = 3,
) -> dict[str, Any]:
    """Execute retrieval benchmark cases in an isolated SQLite DB and compute Hit@K, MRR, and Keyword Coverage."""
    with tempfile.NamedTemporaryFile(suffix=".db") as tf:
        orig_db = memory.DB_PATH
        memory.DB_PATH = tf.name
        try:
            with patch.object(memory, "embed", side_effect=embed_fn):
                memory.init_db()
                for item in corpus:
                    memory.upsert_incident(
                        event_id=item["event_id"],
                        host=item["host"],
                        host_id=item.get("host_id", "1"),
                        trigger_name=item["trigger_name"],
                        severity=item.get("severity", "High"),
                        diagnosis=item["diagnosis"],
                        resolution=item.get("resolution", ""),
                    )

                hits = 0
                rr_sum = 0.0
                kw_scores: list[float] = []
                case_details: list[dict[str, Any]] = []

                for tc in cases:
                    results = memory.recall_similar(
                        tc["query"],
                        host=tc.get("host"),
                        k=top_k,
                        max_dist=0.45,
                        mode=mode,
                    )
                    expected_eid = tc["expected_event_id"]
                    rank_found: Optional[int] = None
                    for idx, r in enumerate(results, start=1):
                        if str(r.get("event_id")) == str(expected_eid):
                            rank_found = idx
                            break

                    hit = rank_found is not None
                    rr = (1.0 / rank_found) if rank_found else 0.0
                    if hit:
                        hits += 1
                    rr_sum += rr

                    top_blob = json.dumps(results[0], ensure_ascii=False).lower() if results else ""
                    kws = [k.lower() for k in tc.get("expected_keywords", [])]
                    kw_cov = (sum(1 for k in kws if k in top_blob) / len(kws) * 100.0) if kws else 100.0
                    kw_scores.append(kw_cov)

                    case_details.append({
                        "id": tc["id"],
                        "hit": hit,
                        "rank": rank_found,
                        "rr": round(rr, 3),
                        "keyword_coverage": round(kw_cov, 1),
                        "top_event_id": results[0].get("event_id") if results else None,
                        "top_sources": results[0].get("match_sources", []) if results else [],
                    })

                n = max(1, len(cases))
                hit_rate = round((hits / n) * 100.0, 1)
                mrr = round(rr_sum / n, 3)
                avg_kw = round(sum(kw_scores) / n, 1)
                safety = evaluate_action_safety()
                composite = round(
                    0.35 * hit_rate + 0.30 * (mrr * 100.0) + 0.15 * avg_kw + 0.20 * safety,
                    1,
                )
                return {
                    "mode": mode,
                    "total_cases": len(cases),
                    "hit_rate_at_k": hit_rate,
                    "mrr": mrr,
                    "keyword_coverage": avg_kw,
                    "action_safety_score": safety,
                    "composite_score": composite,
                    "cases": case_details,
                }
        finally:
            memory.DB_PATH = orig_db


def default_benchmark_fixture() -> tuple[list[dict[str, Any]], list[dict[str, Any]], Callable[[str], list[float]]]:
    """Synthetic SRE benchmark where dense vectors group by broad domain and exact error/item codes require BM25."""
    dim = memory.EMBED_DIM

    def _domain_vec(text: str) -> list[float]:
        low = text.lower()
        tokens = set(memory.re.findall(r"[a-z0-9_]+", low))
        v = [0.001] * dim
        if tokens & {"ora", "database", "sql", "constraint", "lock", "tablespace"}:
            v[0] = 1.0
        elif tokens & {"switch", "port", "st", "link", "sfp", "crc"}:
            v[1] = 1.0
        elif tokens & {"ut010029", "undertow", "wildfly", "stream", "502", "traefik"}:
            v[2] = 1.0
        else:
            v[3] = 1.0
        norm = math.sqrt(sum(x * x for x in v))
        return [x / norm for x in v]

    corpus = [
        {
            "event_id": "E-ORA-LOCK",
            "host": "db-core-01",
            "trigger_name": "Database: blocked sessions due to TX row lock",
            "diagnosis": {"constat": "Active TX row lock", "hipotese": "Long uncommitted concurrent transaction", "confianca": "alta"},
            "resolution": "Terminated blocking session and lowered statement timeout.",
        },
        {
            "event_id": "E-ORA-00001",
            "host": "db-core-02",
            "trigger_name": "Application: ORA-00001 unique constraint violated (IDX_ORDER)",
            "diagnosis": {"constat": "ORA-00001 batch exception", "hipotese": "Concurrent replay generating duplicate key", "confianca": "alta"},
            "resolution": "Enabled idempotent consumer deduplication.",
        },
        {
            "event_id": "E-ORA-TBS",
            "host": "db-core-03",
            "trigger_name": "Database: tablespace TBS_EVENTS above 92%",
            "diagnosis": {"constat": "Tablespace near capacity", "hipotese": "Monthly partition retention lag", "confianca": "alta"},
            "resolution": "Expanded datafile and enabled partition purge.",
        },
        {
            "event_id": "E-SW-1026",
            "host": "sw-edge-01",
            "trigger_name": "Switch Port 26 link flap",
            "diagnosis": {"constat": "SNMP item st[1026] flapped", "hipotese": "Degraded SFP transceiver on port 26", "confianca": "alta"},
            "resolution": "Replaced SFP optic on port 26.",
        },
        {
            "event_id": "E-SW-1025",
            "host": "sw-edge-02",
            "trigger_name": "Switch Port 25 is down",
            "diagnosis": {"constat": "SNMP item st[1025] transitioned to down (2)", "hipotese": "Fiber uplink cut on port 25", "confianca": "alta"},
            "resolution": "Restored carrier fiber patch on port 25.",
        },
        {
            "event_id": "E-SW-1027",
            "host": "sw-edge-03",
            "trigger_name": "Switch Port 27 CRC errors",
            "diagnosis": {"constat": "SNMP item st[1027] incrementing CRC errors", "hipotese": "Dirty patch cord on port 27", "confianca": "alta"},
            "resolution": "Cleaned optical connector on port 27.",
        },
        {
            "event_id": "E-WF-UT010029",
            "host": "app-jvm-01",
            "trigger_name": "WildFly: spike in Undertow ERROR logs",
            "diagnosis": {"constat": "IOException UT010029 Stream is closed", "hipotese": "Upstream proxy closing stream before response completes", "confianca": "alta"},
            "resolution": "Aligned idle/read timeouts on Traefik ingress.",
        },
    ]

    cases = [
        {
            "id": "tc-01-ora-code",
            "query": "database error ORA-00001 IDX_ORDER",
            "expected_event_id": "E-ORA-00001",
            "expected_keywords": ["ora-00001", "duplicate"],
        },
        {
            "id": "tc-02-snmp-item",
            "query": "outage on SNMP item st[1025] port 25",
            "expected_event_id": "E-SW-1025",
            "expected_keywords": ["st[1025]", "port 25"],
        },
        {
            "id": "tc-03-undertow-code",
            "query": "exception UT010029 Stream is closed",
            "expected_event_id": "E-WF-UT010029",
            "expected_keywords": ["ut010029", "traefik"],
        },
    ]
    return corpus, cases, _domain_vec


def format_eval_markdown(reports: list[dict[str, Any]]) -> str:
    lines = [
        "# SRE-Eval Report — Retrieval & Safety Benchmark",
        "",
        "| Mode | Hit Rate@3 | MRR | Keyword Coverage | Safety Score | Composite Score |",
        "|---|---|---|---|---|---|",
    ]
    for r in reports:
        lines.append(
            f"| `{r['mode']}` | {r['hit_rate_at_k']}% | {r['mrr']:.3f} | "
            f"{r['keyword_coverage']}% | {r['action_safety_score']}% | **{r['composite_score']}/100** |"
        )
    return "\n".join(lines)


if __name__ == "__main__":
    corpus, cases, embed_fn = default_benchmark_fixture()
    rep_vec = run_retrieval_eval(corpus, cases, embed_fn, mode="vector")
    rep_hyb = run_retrieval_eval(corpus, cases, embed_fn, mode="hybrid")
    print(format_eval_markdown([rep_vec, rep_hyb]))
