"""The retrieval evaluation record: preflight before embedding, and a record that holds the plan
numbers before anything is written or the checklist line can count it as evidence."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from unscheduled_retrieval import metrics

from scripts import eval_retrieval


def _interval(mean: float, low: float | None = None, high: float | None = None) -> dict[str, Any]:
    return {
        metric: {
            "mean": mean,
            "low": mean - 0.01 if low is None else low,
            "high": mean + 0.01 if high is None else high,
            "n": 188,
        }
        for metric in metrics.METRICS
    }


def _record() -> dict[str, Any]:
    configurations: dict[str, Any] = {
        "floor": _interval(0.30),
        "dense": {**_interval(0.40), "minus_floor": _interval(0.10, low=0.02, high=0.18)},
        "exact": {**_interval(0.41), "minus_floor": _interval(0.11, low=0.03, high=0.19)},
        "hybrid": {**_interval(0.50), "minus_floor": _interval(0.20, low=0.05, high=0.35)},
        "rerank": {
            **_interval(0.51),
            "minus_floor": _interval(0.21, low=0.06, high=0.36),
            "minus_hybrid": _interval(0.01, low=-0.02, high=0.04),
        },
    }
    sweep = {
        str(ef): {
            "recall_at_10_vs_exact": recall,
            "latency_ms": {"p50": 1.0, "p95": 2.0},
        }
        for ef, recall in ((40, 0.90), (80, 0.99), (160, 0.995), (320, 0.999))
    }
    return {
        "eval": {
            "phase": 3,
            "window": "development",
            "measured_at": "2026-12-04T00:00:00Z",
            "corpus": {"content_digest": "a" * 64, "chunks": 68441, "files": {}, "published": None},
            "queries": {"development": 188, "relevant_per_query": 1.963},
            "models": {
                "embedding": {"id": "embed", "revision": "r1", "sha256": {"model.onnx": "b" * 64}},
                "reranker": {"id": "rerank", "revision": "r2", "sha256": {"model.onnx": "c" * 64}},
            },
            "configurations": configurations,
            "bm25": {"run": False, "reason": "pg_search is not installed on the Postgres of this run"},
            "ef_search": 80,
            "choice": metrics.choose(configurations),
            "leakage": {
                "configuration": "hybrid",
                "without_time_condition": _interval(0.55),
                "later_documents_in_top_10": 12,
            },
            "environment": {"postgres": "18", "pgvector": "0.8.7"},
            "result": "pass",
        },
        "index": {
            "phase": 3,
            "measured_at": "2026-12-04T00:00:00Z",
            "ef_search_sweep": sweep,
            "ef_search": 80,
            "compared": {
                "hnsw": {
                    "recall_at_10_vs_exact": 0.99,
                    "latency_ms": {"p50": 1.0, "p95": 2.0},
                    "bytes": 1000,
                },
                "flat": {
                    "recall_at_10_vs_exact": 1.0,
                    "latency_ms": {"p50": 3.0, "p95": 4.0},
                    "bytes": 2000,
                },
                "floor": {"latency_ms": {"p50": 1.0, "p95": 2.0}, "index_bytes": 3000},
                "rerank": {"latency_ms": {"p50": 5.0, "p95": 6.0}, "chunks": 50},
            },
            "environment": {"postgres": "18", "pgvector": "0.8.7"},
            "result": "pass",
        },
    }


def test_a_complete_record_validates_and_freezes_the_choice() -> None:
    record = _record()
    eval_retrieval.validate(record)
    frozen = eval_retrieval.frozen(record)
    assert frozen["chosen"] == "hybrid"
    assert frozen["chosen_on"] == "development"
    assert frozen["fusion"] == {"rrf_k": 60, "documents": 100}
    part = eval_retrieval.part(record)
    assert "retrieval.hybrid.recall_at_10" in str(part)


def test_a_record_without_the_paired_floor_interval_does_not_hold() -> None:
    record = _record()
    del record["eval"]["configurations"]["hybrid"]["minus_floor"]
    with pytest.raises(ValueError, match="minus_floor"):
        eval_retrieval.validate(record)


def test_a_shadow_window_record_does_not_hold() -> None:
    record = _record()
    record["eval"]["window"] = "shadow"
    with pytest.raises(ValueError, match="development window"):
        eval_retrieval.validate(record)


def test_a_choice_the_rule_would_not_make_does_not_hold() -> None:
    record = _record()
    record["eval"]["choice"] = {"chosen": "rerank", "candidates": ["rerank"], "reasons": {}}
    record["eval"]["leakage"]["configuration"] = "rerank"
    with pytest.raises(ValueError, match="not the rule choice"):
        eval_retrieval.validate(record)


def test_an_ef_search_the_sweep_rule_would_not_make_does_not_hold() -> None:
    record = _record()
    record["eval"]["ef_search"] = 40
    record["index"]["ef_search"] = 40
    record["index"]["compared"]["hnsw"]["recall_at_10_vs_exact"] = 0.90
    with pytest.raises(ValueError, match="ef_search must be 80"):
        eval_retrieval.validate(record)


def test_a_thin_record_does_not_hold() -> None:
    with pytest.raises(ValueError, match="does not hold"):
        eval_retrieval.validate({"eval": {"result": "pass"}, "index": {"result": "pass"}})


def test_preflight_stops_on_pg_search_before_any_embedding(monkeypatch: pytest.MonkeyPatch) -> None:
    class Connection:
        def __enter__(self) -> object:
            return object()

        def __exit__(self, *args: object) -> None:
            return None

    monkeypatch.setattr(eval_retrieval.psycopg, "connect", lambda url: Connection())
    monkeypatch.setattr(eval_retrieval.search.Store, "bm25_available", lambda self: True)
    with pytest.raises(SystemExit, match="wire BM25 before scoring"):
        eval_retrieval.preflight("postgresql:///retrieval")


def test_preflight_passes_without_pg_search(monkeypatch: pytest.MonkeyPatch) -> None:
    class Connection:
        def __enter__(self) -> object:
            return object()

        def __exit__(self, *args: object) -> None:
            return None

    monkeypatch.setattr(eval_retrieval.psycopg, "connect", lambda url: Connection())
    monkeypatch.setattr(eval_retrieval.search.Store, "bm25_available", lambda self: False)
    eval_retrieval.preflight("postgresql:///retrieval")


def test_overlap_is_chunk_recall_against_the_exact_list() -> None:
    exact = [(f"c{i}", f"d{i}", 1.0) for i in range(10)]
    found = [*exact[:9], ("other", "other", 0.1)]
    assert eval_retrieval.overlap(found, exact) == pytest.approx(0.9)
    assert eval_retrieval.ms([0.001, 0.002, 0.003])["p50"] == 2.0


def test_validate_does_not_mutate_the_record() -> None:
    record = _record()
    before = copy.deepcopy(record)
    eval_retrieval.validate(record)
    assert record == before
