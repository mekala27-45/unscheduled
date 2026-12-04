"""The retrieval evaluation of the Phase 3 plan on the development window (step 5).

    python scripts/eval_retrieval.py --corpus data/corpus --database-url postgresql://...

Reads the corpus that scripts/build_corpus.py wrote (checked against its manifest), embeds every chunk
and every development query with the pinned embedding model, loads them into a Postgres schema with a
text index and an HNSW index, and runs every configuration of evaluation/phase3_plan.yaml on every
development query at its day 0:

1. ef_search, the smallest of 40, 80, 160 and 320 whose HNSW recall at 10 against the exact list is
   at least 0.98;
2. the floor, dense, exact, hybrid and rerank, each scored at the grain of documents with 2000
   paired bootstrap resamples, the hybrid fusing the floor and dense top 100 documents; BM25 is
   recorded as not run where pg_search is absent, and a host with pg_search stops before any
   embedding until that configuration is wired;
3. the choice by the plan's rule, written to config/retrieval.yaml for the agent_points stage;
4. the index comparison (HNSW against the flat index: recall, latency, bytes), and the chosen
   configuration again without the time condition, to show what leakage would add.

Writes results/retrieval/eval.json, results/retrieval/index.json, config/retrieval.yaml and
results/parts/retrieval.json. The shadow window is not read here: it is scored once, after the
agent_points stage is hashed (scripts/register.py).
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import statistics
import sys
import time
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any, TypeGuard

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import numpy as np
import polars as pl
import psycopg
import yaml
from unscheduled_core.hashing import sha256_file
from unscheduled_core.manifest import ManifestBuilder
from unscheduled_retrieval import embed, metrics, search

ROOT = Path(__file__).resolve().parents[1]
EF_SEARCH = (40, 80, 160, 320)
INDEX_RECALL = 0.98
SCHEMA = "retrieval_eval"
OUT = ROOT / "results" / "retrieval"
PART = ROOT / "results" / "parts" / "retrieval.json"
FROZEN = ROOT / "config" / "retrieval.yaml"
CONFIGURATIONS = ("floor", "dense", "exact", "hybrid", "rerank")


def read_corpus(folder: Path) -> tuple[dict[str, Any], pl.DataFrame, pl.DataFrame]:
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("status") != "built":
        raise SystemExit(f"eval: the corpus in {folder} is not built ({manifest.get('status')})")
    for name, entry in manifest["files"].items():
        if sha256_file(folder / name) != entry["sha256"]:
            raise SystemExit(f"eval: {folder / name} does not match its digest in the manifest")
    return manifest, pl.read_parquet(folder / "chunks.parquet"), pl.read_parquet(folder / "queries.parquet")


def vectors(chunks: pl.DataFrame, encoder: embed.Encoder, cache: Path) -> np.ndarray:
    if cache.exists():
        stored: np.ndarray = np.load(cache)
        if stored.shape == (chunks.height, embed.DIMENSIONS):
            return stored
    out = encoder.encode(chunks.get_column("text").to_list())
    cache.parent.mkdir(parents=True, exist_ok=True)
    np.save(cache, out)
    return out


def ms(seconds: list[float]) -> dict[str, float]:
    ordered = sorted(seconds)
    p95 = ordered[min(len(ordered) - 1, round(0.95 * (len(ordered) - 1)))]
    return {"p50": round(statistics.median(ordered) * 1000, 2), "p95": round(p95 * 1000, 2)}


def overlap(found: list[search.Hit], exact: list[search.Hit], k: int = 10) -> float:
    reference = {c for c, _, _ in exact[:k]}
    return len(reference & {c for c, _, _ in found[:k]}) / len(reference) if reference else 1.0


def preflight(database_url: str) -> None:
    """Stop before embedding on a host whose pg_search would need the BM25 configuration wired.

    The connection string is never printed. A short connection here also proves the database
    answers before the long embedding step starts.
    """
    try:
        with psycopg.connect(database_url) as conn:
            available = search.Store(conn, SCHEMA).bm25_available()
    except psycopg.Error as error:
        raise SystemExit(
            f"eval: the database did not answer the preflight check ({type(error).__name__})"
        ) from error
    if available:
        raise SystemExit("eval: pg_search is installed on this Postgres; wire BM25 before scoring here")


def _finite(value: Any) -> TypeGuard[float]:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(float(value))


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _latency_ok(value: Any) -> bool:
    latency = _as_dict(value)
    return all(_finite(latency.get(key)) and float(latency[key]) >= 0 for key in ("p50", "p95"))


def _interval_problems(where: str, entry: Any) -> list[str]:
    if not isinstance(entry, dict):
        return [f"{where} is missing"]
    problems: list[str] = []
    for metric in metrics.METRICS:
        row = entry.get(metric)
        if not isinstance(row, dict):
            problems.append(f"{where}.{metric} is missing")
            continue
        n = row.get("n")
        if not isinstance(n, int) or isinstance(n, bool) or n < 0:
            problems.append(f"{where}.{metric}.n is not a count")
            continue
        if n == 0:
            if metric != "advisory_recall_at_10":
                problems.append(f"{where}.{metric} has no queries")
            continue
        if not all(_finite(row.get(key)) for key in ("mean", "low", "high")):
            problems.append(f"{where}.{metric} is not finite")
        elif float(row["low"]) > float(row["high"]):
            problems.append(f"{where}.{metric} interval is inverted")
    return problems


def validate(record: dict[str, Any]) -> None:
    """The records hold every number the checklist line claims, or nothing is written.

    This reads the measured record back against the plan: the development window only, every
    configuration paired with the floor, the reranker paired with hybrid, the choice the rule
    makes from the recorded intervals, the ef_search the sweep rule makes, the leakage contrast,
    and the index comparison against the exact list.
    """
    problems: list[str] = []
    ev = _as_dict(record.get("eval"))
    ix = _as_dict(record.get("index"))
    if not ev or not ix:
        raise ValueError("retrieval record needs eval and index records")
    if ev.get("result") != "pass" or ix.get("result") != "pass":
        problems.append("eval and index results must both pass")
    if ev.get("phase") != 3 or ev.get("window") != "development":
        problems.append("the evaluation must be phase 3 on the development window")
    queries = _as_dict(ev.get("queries"))
    if not isinstance(queries.get("development"), int) or queries["development"] < 1:
        problems.append("the development query count is missing")
    corpus = _as_dict(ev.get("corpus"))
    if not corpus.get("content_digest") or not isinstance(corpus.get("chunks"), int) or corpus["chunks"] < 1:
        problems.append("the corpus digest and chunk count are missing")
    models = _as_dict(ev.get("models"))
    for name in ("embedding", "reranker"):
        model = _as_dict(models.get(name))
        digests = _as_dict(model.get("sha256"))
        if not model.get("id") or not model.get("revision") or not digests or not all(digests.values()):
            problems.append(f"the {name} model pin and digests are missing")
    bm25 = _as_dict(ev.get("bm25"))
    if bm25.get("run") is not False or not bm25.get("reason"):
        problems.append("the BM25 outcome and its reason are missing")

    configurations = _as_dict(ev.get("configurations"))
    if set(configurations) != set(CONFIGURATIONS):
        problems.append("the configurations must be floor, dense, exact, hybrid and rerank")
    for name in CONFIGURATIONS:
        entry = configurations.get(name)
        problems.extend(_interval_problems(f"configurations.{name}", entry))
        if name != "floor" and isinstance(entry, dict):
            problems.extend(
                _interval_problems(f"configurations.{name}.minus_floor", entry.get("minus_floor"))
            )
    rerank = _as_dict(configurations.get("rerank"))
    problems.extend(_interval_problems("configurations.rerank.minus_hybrid", rerank.get("minus_hybrid")))

    choice = _as_dict(ev.get("choice"))
    if choice.get("chosen") not in metrics.SIMPLER:
        problems.append("the chosen configuration is missing")
    elif not problems:
        try:
            expected = metrics.choose(configurations)["chosen"]
        except (KeyError, TypeError, ValueError):
            problems.append("the choice cannot be read back from the recorded intervals")
        else:
            if expected != choice["chosen"]:
                problems.append(f"the recorded choice {choice['chosen']} is not the rule choice {expected}")
    leakage = _as_dict(ev.get("leakage"))
    if leakage.get("configuration") != choice.get("chosen"):
        problems.append("the leakage contrast must rerun the chosen configuration")
    later = leakage.get("later_documents_in_top_10")
    if not isinstance(later, int) or isinstance(later, bool) or later < 0:
        problems.append("the leakage later document count is missing")
    problems.extend(
        _interval_problems("leakage.without_time_condition", leakage.get("without_time_condition"))
    )

    sweep = _as_dict(ix.get("ef_search_sweep"))
    recalls: dict[int, float] = {}
    for ef in EF_SEARCH:
        row = _as_dict(sweep.get(str(ef)))
        recall = row.get("recall_at_10_vs_exact")
        if not _finite(recall) or not 0.0 <= float(recall) <= 1.0:
            problems.append(f"the ef_search sweep at {ef} has no recall against exact")
        else:
            recalls[ef] = float(recall)
        if not _latency_ok(row.get("latency_ms")):
            problems.append(f"the ef_search sweep at {ef} has no latency")
    passing = [ef for ef in EF_SEARCH if recalls.get(ef, 0.0) >= INDEX_RECALL]
    expected_ef = passing[0] if passing else EF_SEARCH[-1]
    if ev.get("ef_search") != expected_ef or ix.get("ef_search") != expected_ef:
        problems.append(f"ef_search must be {expected_ef} by the sweep rule")
    compared = _as_dict(ix.get("compared"))
    for name in ("hnsw", "flat", "floor", "rerank"):
        if not isinstance(compared.get(name), dict):
            problems.append(f"the index comparison is missing {name}")
    hnsw = _as_dict(compared.get("hnsw"))
    flat = _as_dict(compared.get("flat"))
    if hnsw.get("recall_at_10_vs_exact") != recalls.get(expected_ef):
        problems.append("the HNSW recall must match the chosen ef_search sweep row")
    if flat.get("recall_at_10_vs_exact") != 1.0:
        problems.append("the flat index is the exact reference and must recall 1.0")
    for name, row in (("hnsw", hnsw), ("flat", flat)):
        if not isinstance(row.get("bytes"), int) or row["bytes"] < 1:
            problems.append(f"the {name} index byte count is missing")
        if not _latency_ok(row.get("latency_ms")):
            problems.append(f"the {name} latency is missing")
    environment = _as_dict(ix.get("environment"))
    if not environment.get("postgres") or not environment.get("pgvector"):
        problems.append("the Postgres and pgvector versions are missing")
    if problems:
        raise ValueError("retrieval record does not hold: " + "; ".join(problems))


def run(args: argparse.Namespace) -> dict[str, Any]:
    manifest, chunks, queries = read_corpus(args.corpus)
    dev = queries.filter(pl.col("window") == "development").sort("cve_id")
    if dev.height == 0:
        raise SystemExit("eval: the corpus has no development queries")
    preflight(args.database_url)
    pins = embed.pins(ROOT)
    emb = embed.fetch(
        pins["embedding"]["id"],
        pins["embedding"]["revision"],
        ["tokenizer.json", pins["embedding"]["onnx"]],
        ROOT,
    )
    rer = embed.fetch(
        pins["reranker"]["id"],
        pins["reranker"]["revision"],
        ["tokenizer.json", pins["reranker"]["onnx"]],
        ROOT,
    )
    encoder = embed.Encoder(
        emb.files["tokenizer.json"], emb.files[pins["embedding"]["onnx"]], threads=args.threads
    )
    cross = embed.CrossEncoder(
        rer.files["tokenizer.json"], rer.files[pins["reranker"]["onnx"]], threads=args.threads
    )

    started = time.perf_counter()
    cache = (
        ROOT
        / "data"
        / "cache"
        / "retrieval"
        / f"vectors-{manifest['content_digest'][:16]}-{emb.revision[:12]}.npy"
    )
    chunk_vectors = vectors(chunks, encoder, cache)
    embed_s = time.perf_counter() - started
    query_vectors = encoder.encode_queries(dev.get_column("query").to_list())

    with psycopg.connect(args.database_url) as conn:
        store = search.Store(conn, SCHEMA)
        store.create()
        store.load(chunks, chunk_vectors)
        built = store.index()
        sizes = store.sizes()
        server = conn.execute("show server_version").fetchone()
        pgvector = conn.execute("select extversion from pg_extension where extname = 'vector'").fetchone()
        flat = search.Flat(chunks, chunk_vectors)
        texts = dict(
            zip(chunks.get_column("chunk_id").to_list(), chunks.get_column("text").to_list(), strict=True)
        )

        rows = list(dev.iter_rows(named=True))
        floor_hits: list[list[search.Hit]] = []
        exact_hits: list[list[search.Hit]] = []
        timing: dict[str, list[float]] = {"floor": [], "dense": [], "exact": [], "rerank": []}
        by_ef: dict[int, list[list[search.Hit]]] = {ef: [] for ef in EF_SEARCH}
        ef_timing: dict[int, list[float]] = {ef: [] for ef in EF_SEARCH}
        for i, q in enumerate(rows):
            at = q["day0"]
            t0 = time.perf_counter()
            floor_hits.append(search.until_documents(partial(store.floor, q["query"], at)))
            timing["floor"].append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            exact_hits.append(search.until_documents(partial(flat.search, query_vectors[i], at)))
            timing["exact"].append(time.perf_counter() - t0)
            for ef in EF_SEARCH:
                t0 = time.perf_counter()
                by_ef[ef].append(store.dense(query_vectors[i], at, ef))
                ef_timing[ef].append(time.perf_counter() - t0)

        sweep = {
            ef: round(float(np.mean([overlap(h, e) for h, e in zip(by_ef[ef], exact_hits, strict=True)])), 4)
            for ef in EF_SEARCH
        }
        passing = [ef for ef in EF_SEARCH if sweep[ef] >= INDEX_RECALL]
        ef_search = passing[0] if passing else EF_SEARCH[-1]
        # The sweep reads chunk lists against the exact chunk list. The configurations read
        # documents, so the chosen ef_search is read again until it holds 100 documents.
        dense_hits: list[list[search.Hit]] = []
        for i, q in enumerate(rows):
            at = q["day0"]
            t0 = time.perf_counter()
            dense_hits.append(search.until_documents(partial(store.dense, query_vectors[i], at, ef_search)))
            timing["dense"].append(time.perf_counter() - t0)

        def ranked(name: str, floor: list[search.Hit], dense: list[search.Hit], query: str) -> list[str]:
            """The documents a configuration returns for one query, in order."""
            if name == "floor":
                return search.documents(floor)
            if name == "dense":
                return search.documents(dense)
            fused = search.rrf(
                [search.documents(floor, k=search.FUSED), search.documents(dense, k=search.FUSED)]
            )
            if name == "hybrid":
                return fused
            candidates = search.hybrid_chunks(fused, [floor, dense])
            return search.documents(
                search.rerank(candidates, texts, lambda passages: cross.score(query, passages))
            )

        docs: dict[str, list[list[str]]] = {name: [] for name in CONFIGURATIONS}
        for i, q in enumerate(rows):
            docs["floor"].append(ranked("floor", floor_hits[i], dense_hits[i], q["query"]))
            docs["dense"].append(ranked("dense", floor_hits[i], dense_hits[i], q["query"]))
            docs["exact"].append(search.documents(exact_hits[i]))
            docs["hybrid"].append(ranked("hybrid", floor_hits[i], dense_hits[i], q["query"]))
            t0 = time.perf_counter()
            docs["rerank"].append(ranked("rerank", floor_hits[i], dense_hits[i], q["query"]))
            timing["rerank"].append(time.perf_counter() - t0)

        scored = {
            name: [
                metrics.per_query(d, q["relevant"], q["relevant_advisories"])
                for d, q in zip(lists, rows, strict=True)
            ]
            for name, lists in docs.items()
        }
        draws = metrics.resamples(len(rows))
        summary = metrics.summarize(scored, draws)
        summary["rerank"]["minus_hybrid"] = metrics.paired(scored["rerank"], scored["hybrid"], draws)
        choice = metrics.choose(summary)

        # The chosen configuration again with no time condition: what documents known only after
        # day 0 would add to the metrics, and how many of them reach the first ten.
        untimed: list[dict[str, float]] = []
        later = 0
        for i, q in enumerate(rows):
            floor_all = search.until_documents(partial(store.floor, q["query"], q["day0"], timed=False))
            dense_all = search.until_documents(
                partial(store.dense, query_vectors[i], q["day0"], ef_search, timed=False)
            )
            found = ranked(choice["chosen"], floor_all, dense_all, q["query"])
            visible_then = set(flat.docs[flat.mask(q["day0"])].tolist())
            later += sum(1 for d in found[:10] if d not in visible_then)
            untimed.append(metrics.per_query(found, q["relevant"], q["relevant_advisories"]))

    leak = metrics.summarize({"floor": scored[choice["chosen"]], "untimed": untimed}, draws)["untimed"]
    measured_at = datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")
    environment = {
        "python": platform.python_version(),
        "machine": platform.machine(),
        "postgres": server[0] if server else None,
        "pgvector": pgvector[0] if pgvector else None,
        "threads": args.threads,
    }
    eval_record = {
        "phase": 3,
        "window": "development",
        "measured_at": measured_at,
        "corpus": {
            "content_digest": manifest["content_digest"],
            "chunks": chunks.height,
            "files": manifest["files"],
            "published": manifest.get("published"),
        },
        "queries": {
            "development": dev.height,
            "relevant_per_query": round(float(np.mean(dev.get_column("relevant").list.len().to_numpy())), 3),
        },
        "models": {
            "embedding": {**pins["embedding"], "sha256": emb.digests()},
            "reranker": {**pins["reranker"], "sha256": rer.digests()},
        },
        "configurations": summary,
        "bm25": {"run": False, "reason": "pg_search is not installed on the Postgres of this run"},
        "ef_search": ef_search,
        "choice": choice,
        "leakage": {
            "configuration": choice["chosen"],
            "without_time_condition": leak,
            "later_documents_in_top_10": later,
            "note": "the chosen configuration run again with no time condition: what the metrics would gain from documents known only after day 0",
        },
        "environment": environment,
        "result": "pass",
    }
    index_record = {
        "phase": 3,
        "measured_at": measured_at,
        "hnsw": {
            "m": search.HNSW_M,
            "ef_construction": search.HNSW_EF_CONSTRUCTION,
            "build_s": round(built["hnsw"], 2),
        },
        "ef_search_sweep": {
            str(ef): {"recall_at_10_vs_exact": sweep[ef], "latency_ms": ms(ef_timing[ef])} for ef in EF_SEARCH
        },
        "ef_search": ef_search,
        "rule": f"the smallest ef_search whose HNSW recall at 10 against the exact list is at least {INDEX_RECALL}",
        "compared": {
            "hnsw": {
                "recall_at_10_vs_exact": sweep[ef_search],
                "latency_ms": ms(timing["dense"]),
                "bytes": sizes["chunk_hnsw"],
            },
            "flat": {"recall_at_10_vs_exact": 1.0, "latency_ms": ms(timing["exact"]), "bytes": flat.bytes},
            "floor": {"latency_ms": ms(timing["floor"]), "index_bytes": sizes["chunk_text"]},
            "rerank": {"latency_ms": ms(timing["rerank"]), "chunks": search.RERANKED},
        },
        "sizes": sizes,
        "embedding_s": round(embed_s, 1),
        "environment": environment,
        "result": "pass",
    }
    record = {"eval": eval_record, "index": index_record}
    validate(record)
    return record


def frozen(record: dict[str, Any]) -> dict[str, Any]:
    ev = record["eval"]
    return {
        "chosen": ev["choice"]["chosen"],
        "chosen_on": "development",
        "chosen_at": ev["measured_at"],
        "ef_search": ev["ef_search"],
        "hnsw": {"m": search.HNSW_M, "ef_construction": search.HNSW_EF_CONSTRUCTION},
        "fusion": {"rrf_k": search.RRF_K, "documents": search.FUSED},
        "rerank": {"chunks": search.RERANKED},
        "models": ev["models"],
        "corpus_content_digest": ev["corpus"]["content_digest"],
    }


def part(record: dict[str, Any]) -> dict[str, Any]:
    ev, ix = record["eval"], record["index"]
    m = ManifestBuilder(ev["measured_at"][:10])
    population = f"the {ev['queries']['development']} development queries of corpus {ev['corpus']['content_digest'][:12]}"
    for name, entry in ev["configurations"].items():
        for metric in ("recall_at_10", "mrr_at_10", "ndcg_at_10"):
            m.value(
                f"retrieval.{name}.{metric}",
                round(entry[metric]["mean"], 4),
                "float3",
                origin="scripts/eval_retrieval.py",
                population=population,
                source="build",
            )
    m.value(
        "retrieval.queries.development",
        ev["queries"]["development"],
        "int",
        origin="scripts/eval_retrieval.py",
        population=population,
        source="build",
    )
    m.value(
        "retrieval.ef_search",
        ev["ef_search"],
        "int",
        origin="scripts/eval_retrieval.py",
        population=population,
        source="build",
    )
    m.value(
        "retrieval.hnsw.recall_vs_exact",
        ix["compared"]["hnsw"]["recall_at_10_vs_exact"],
        "float3",
        origin="scripts/eval_retrieval.py",
        population=population,
        source="build",
    )
    return m.dump()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--corpus", type=Path, default=ROOT / "data" / "corpus")
    parser.add_argument("--database-url", required=True)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument(
        "--write", action="store_true", help="write the results, the part and config/retrieval.yaml"
    )
    args = parser.parse_args(argv)
    record = run(args)
    print(
        json.dumps({"choice": record["eval"]["choice"], "ef_search": record["eval"]["ef_search"]}, indent=1)
    )
    if args.write:
        OUT.mkdir(parents=True, exist_ok=True)
        (OUT / "eval.json").write_text(
            json.dumps(record["eval"], indent=1, default=str) + "\n", encoding="utf-8"
        )
        (OUT / "index.json").write_text(
            json.dumps(record["index"], indent=1, default=str) + "\n", encoding="utf-8"
        )
        FROZEN.write_text(yaml.safe_dump(frozen(record), sort_keys=False), encoding="utf-8")
        PART.write_text(json.dumps(part(record), indent=1, sort_keys=True) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
