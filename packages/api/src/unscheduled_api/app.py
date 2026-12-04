"""The API as a FastAPI app. Every route of section 12, the problem documents, CORS and the budget.

    GET  /health                     database facts, data freshness, the release, the version
    GET  /v1/meta                    lock digests, the bundle, the statement, the NVD notice, attribution
    GET  /v1/cves/{id}               every field with its source and known_from; ?as_of= for a past day
    GET  /v1/cves                    filtered, newest first, cursor pages of at most 100
    GET  /v1/cves/{id}/timeline      the ruler events in time order
    GET  /v1/backlog                 the Q1 to Q6 values from the manifest
    GET  /v1/products                the stand ins with their pins
    GET  /v1/products/{id}/exposure  findings on a snapshot date, each CVE as known that day
    POST /v1/match                   a CycloneDX or SPDX JSON SBOM up to the upload limit
    GET  /v1/legacy/report.csv       the customer's legacy CSV, written by the strangler adapter
    POST /internal/sync              one bounded step of loading the newest serving release
    GET  /internal/sync              the same handler, for the Vercel cron, which sends GET
    POST /v1/triage                  a triage run for a CVE to its first approval interrupt
    GET  /v1/runs                    the newest runs
    GET  /v1/runs/{id}               one run: its drafts, their checks, the costs per node
    POST /v1/approvals               a person's decision on a draft hash, with the approver's token
    GET  /v1/search                  ranked advisory chunks as known at the end of a past day
    POST /mcp                        the MCP server over streamable HTTP, stateless

/health and /v1/meta are free; every /v1 data route counts against the client's daily budget.
"""

from __future__ import annotations

import re
import time
import traceback
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import UTC, date, datetime
from pathlib import Path as FilePath
from typing import Annotated, Any, Literal

import sqlalchemy as sa
import structlog
from fastapi import Depends, FastAPI, Path, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
from pydantic import BeforeValidator, JsonValue
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.routing import Route
from unscheduled_core.hashing import sha256_file
from unscheduled_core.statements import GHSA_ATTRIBUTION, NVD_NOTICE
from unscheduled_mcp import server as mcp_server

from unscheduled_api import (
    VERSION,
    agent_tools,
    cves,
    exposure,
    labels,
    legacy,
    logs,
    matching,
    migrate,
    openapi,
    predictions,
    timing,
)
from unscheduled_api.budget import LOOKUPS, MATCHES, TRIAGE, client_address
from unscheduled_api.problems import MEDIA_TYPE, FieldError, ProblemError
from unscheduled_api.releases import OWNER, REPO, TAG_PREFIX
from unscheduled_api.schemas import (
    ApprovalRequest,
    Backlog,
    BundleFacts,
    BundleFile,
    CvePage,
    CveRecord,
    DataFacts,
    Exposure,
    Health,
    LabelList,
    LabelRequest,
    LabelResult,
    Limits,
    MatchCounts,
    MatchResponse,
    Meta,
    ModelsDocument,
    PredictRequest,
    PredictResponse,
    Products,
    ReleaseFacts,
    RunList,
    RunView,
    SbomSummary,
    SearchResults,
    SyncChunk,
    SyncResponse,
    Timeline,
    TriageRequest,
)
from unscheduled_api.scoring import NOTE as PREDICT_NOTE
from unscheduled_api.services import Services, database_errors, database_problem
from unscheduled_api.settings import Settings
from unscheduled_api.sync import CALLS_PER_MINUTE

log = structlog.get_logger("unscheduled.api")

UPLOAD_TYPES = frozenset({"application/json", "application/vnd.cyclonedx+json", "application/spdx+json"})
PREDICT_MAX_BYTES = 16_384
PRODUCT_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$"
AS_OF_PATTERN = r"^(pin|today|[0-9]{4}-[0-9]{2}-[0-9]{2})$"
STORED = (
    "Only the sha256 of the document, its size, the component and finding counts, the time taken and "
    "a salted hash of the client were stored. The document itself was not."
)
SBOM_SCHEMA: dict[str, Any] = {
    "anyOf": [
        {
            "title": "CycloneDX JSON",
            "type": "object",
            "required": ["bomFormat", "specVersion"],
            "properties": {
                "bomFormat": {"const": "CycloneDX"},
                "specVersion": {"type": "string"},
                "components": {"type": "array", "items": {"type": "object"}},
            },
        },
        {
            "title": "SPDX 2 JSON",
            "type": "object",
            "required": ["spdxVersion"],
            "properties": {
                "spdxVersion": {"type": "string", "pattern": "^SPDX-2\\.[0-9]+$"},
                "packages": {"type": "array", "items": {"type": "object"}},
            },
        },
    ]
}
DATA_ERRORS = (404, 422, 429, 500, 503)
ISO_DATE = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}$")
RUN_PATTERN = r"^[0-9a-f]{32}$"
TRIAGE_TEXT = (
    "Runs the triage graph for the CVE over what the slice knew at the end of as_of (or now): the match, "
    "the fixed version from the advisories known by then, the KEV listing and exploit signals, the "
    "retrieved advisory chunks, a drafted patch plan and, for a listed or exploited CVE, an early "
    "warning, each checked claim by claim against its cited source. It answers at the first approval "
    "interrupt. A client may start a number of runs each UTC day and the API a number in all "
    "(config/providers.yaml, serving); past either, the no model floor drafts and the run says so. "
    "Nothing is applied, sent or filed: a draft becomes approved only by a person's decision on its hash."
)
LABEL_TEXT = (
    "Ajay's label on one of the forty development drafts the judge is calibrated against: usable or "
    "not, with a short reason. The approver's token travels as Authorization: Bearer, as for a "
    "decision; without it, or on a hash that is not the hash of the draft, nothing is recorded."
)

APPROVAL_TEXT = (
    "The approver's token travels as Authorization: Bearer. The API keeps only its SHA-256, hashes what "
    "it receives, compares the two in constant time and logs neither; without the token, or on a hash "
    "that is not the hash of the draft that waits, nothing is recorded and the run does not move."
)


def _iso_date(value: Any) -> Any:
    """A day as YYYY-MM-DD and nothing else: no Unix times, no timestamps, which pydantic would accept."""
    if isinstance(value, date):
        return value
    if not isinstance(value, str) or not ISO_DATE.match(value):
        raise ValueError("a date is written YYYY-MM-DD")
    return value


IsoDate = Annotated[date, BeforeValidator(_iso_date)]


def local_locks(root: FilePath) -> dict[str, JsonValue]:
    """The lock files committed in data/locks, by source, with the digest of each."""
    folder = root / "data" / "locks"
    if not folder.is_dir():
        return {}
    return {
        path.name.removesuffix(".lock.json"): {"lock_sha256": sha256_file(path)}
        for path in sorted(folder.glob("*.lock.json"))
    }


def create_app(services: Services | None = None, *, settings: Settings | None = None) -> FastAPI:
    logs.configure()
    svc = services or Services.build(settings)
    # The MCP server over streamable HTTP, stateless: each request stands alone, as a function must.
    mcp_app, mcp_running = mcp_server.http_app(agent_tools.build(svc, counted=True))

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        if svc.engine is not None and svc.settings.migrate_on_start:
            failed = await run_in_threadpool(migrate.upgrade, svc.settings)
            if failed is None and svc.budget is not None:
                try:
                    await run_in_threadpool(svc.budget.salt)
                except sa.exc.SQLAlchemyError as err:
                    log.error("the client salt could not be made", error=type(err).__name__)
        async with mcp_running():
            yield
        svc.dispose()

    app = FastAPI(
        title="unscheduled",
        version=VERSION,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url=None,
        swagger_ui_parameters={"defaultModelsExpandDepth": 0},
    )
    app.state.services = svc
    openapi.install(app)
    # Not a REST route, so not in the OpenAPI document: the MCP endpoint, its tools those of
    # packages/mcp, each call counted against the caller's budget as the routes count theirs. POST
    # only: stateless, it has no session to end with DELETE, and a GET stream would hold a function
    # open until its time ran out, so both answer 405.
    app.router.routes.append(Route("/mcp", endpoint=mcp_app, methods=["POST"]))

    # Problems ------------------------------------------------------------------------------------

    def problem(request: Request, err: ProblemError) -> JSONResponse:
        doc = err.document(instance=request.url.path, statement=svc.statement, data_version=svc.label())
        return JSONResponse(
            doc.model_dump(mode="json", exclude_none=True),
            status_code=err.kind.status,
            media_type=MEDIA_TYPE,
            headers=err.headers,
        )

    async def on_problem(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, ProblemError)
        return await run_in_threadpool(problem, request, exc)

    async def on_invalid(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, RequestValidationError)
        errors = [
            FieldError(location=".".join(str(p) for p in e.get("loc", ())), message=str(e.get("msg", "")))
            for e in exc.errors()
        ][:20]
        err = ProblemError("invalid-request", "one or more parameters did not validate", errors=errors)
        return await run_in_threadpool(problem, request, err)

    async def on_http(request: Request, exc: Exception) -> Response:
        assert isinstance(exc, StarletteHTTPException)
        status = exc.status_code
        if status == 404:
            err = ProblemError("not-found", f"no route answers {request.url.path}")
        elif status == 405:
            # Two routes can share a path (the sync answers GET and POST), so Allow is the union of
            # every route that matches the path, not only the first one the router tried.
            allowed = sorted(
                {
                    method
                    for route in app.routes
                    if isinstance(route, APIRoute) and route.path_regex.match(request.url.path)
                    for method in route.methods or ()
                }
            )
            err = ProblemError(
                "method-not-allowed",
                f"{request.method} is not allowed on {request.url.path}",
                headers={"Allow": ", ".join(allowed)},
            )
        elif status == 413:
            err = ProblemError("payload-too-large", str(exc.detail))
        elif status == 415:
            err = ProblemError("unsupported-media-type", str(exc.detail))
        elif 400 <= status < 500:
            err = ProblemError("invalid-request", str(exc.detail))
        else:
            err = ProblemError("internal", "the server failed while answering")
        return await run_in_threadpool(problem, request, err)

    async def on_error(request: Request, exc: Exception) -> Response:
        if isinstance(exc, sa.exc.OperationalError | sa.exc.InterfaceError):
            return await run_in_threadpool(problem, request, database_problem(exc))
        frames = [f"{FilePath(f.filename).name}:{f.lineno}" for f in traceback.extract_tb(exc.__traceback__)]
        log.error("unhandled", error=type(exc).__name__, path=request.url.path, frames=frames[-8:])
        err = ProblemError("internal", "the server failed while answering; the error was logged by its type")
        return await run_in_threadpool(problem, request, err)

    app.add_exception_handler(ProblemError, on_problem)
    app.add_exception_handler(RequestValidationError, on_invalid)
    app.add_exception_handler(StarletteHTTPException, on_http)
    app.add_exception_handler(Exception, on_error)

    # Every response: the data version header and one log line ------------------------------------

    @app.middleware("http")
    async def stamp(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        started = time.perf_counter()
        response = await call_next(request)
        elapsed = timing.elapsed_ms(started, time.perf_counter())
        parts: list[tuple[str, float]] = list(getattr(request.state, "timings", []))
        parts.append(("app", elapsed))
        value = timing.header(parts)
        if value:
            existing = response.headers.get("Server-Timing")
            response.headers["Server-Timing"] = f"{existing}, {value}" if existing else value
        response.headers.setdefault("X-Data-Version", await run_in_threadpool(svc.label))
        route = request.scope.get("route")
        client = getattr(request.state, "client", None)
        log.info(
            "request",
            method=request.method,
            route=getattr(route, "path", None) or "unmatched",
            status=response.status_code,
            ms=round(elapsed, 1),
            client=client[:8] if isinstance(client, str) else None,
        )
        return response

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(svc.settings.cors_origins),
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Accept", "Authorization"],
        expose_headers=[
            "X-Data-Version",
            "X-Budget-Limit",
            "X-Budget-Remaining",
            "Retry-After",
            "Server-Timing",
        ],
        max_age=600,
    )

    # Dependencies --------------------------------------------------------------------------------

    def charge_lookup(request: Request, response: Response) -> None:
        budget = svc.require_budget()
        try:
            client, used, limit = budget.charge(client_address(request), LOOKUPS)
        except sa.exc.SQLAlchemyError as err:
            raise database_problem(err) from err
        request.state.client = client
        headers = {"X-Budget-Limit": str(limit), "X-Budget-Remaining": str(max(limit - used, 0))}
        request.state.budget_headers = headers
        response.headers.update(headers)

    def require_data() -> None:
        state = svc.versions.state()
        if svc.engine is None or state is None:
            raise ProblemError("database-unavailable", "the database is not configured or did not answer")
        if state.loaded is None:
            raise ProblemError(
                "data-not-loaded",
                "no serving bundle has been loaded yet; the sync loads the newest release",
                context={"loading": (state.loading or {}).get("target", {}).get("tag")},
            )

    looked_up = [Depends(charge_lookup), Depends(require_data)]
    # Counted like a lookup, but reads no serving data: the drafts to label are a committed file.
    counted_only = [Depends(charge_lookup)]

    # Service -------------------------------------------------------------------------------------

    @app.get(
        "/health",
        response_model=Health,
        tags=["service"],
        summary="Whether the API, its database and its data are ready, and how fresh each source is",
        response_description="Whether each part is ready, with the freshness of every source",
        responses=openapi.problem_responses(500),
    )
    def health() -> Health:
        facts, last = svc.facts.get()
        state = svc.versions.state()
        loaded = (state.loaded if state else None) or {}
        loading = (state.loading if state else None) or {}
        check = (state.release_check if state else None) or {}
        newest = check.get("newest") or {}
        data = DataFacts(
            data_version=svc.label(),
            tag=loaded.get("tag"),
            generated_at=loaded.get("generated_at"),
            loaded_at=loaded.get("loaded_at"),
            lake_digest=loaded.get("lake_digest"),
            loading=(loading.get("target") or {}).get("tag"),
            counts=loaded.get("counts"),
            freshness=loaded.get("freshness"),
            sources=loaded.get("sources"),
            last_sync=last,
        )
        degraded = facts.configured and (not facts.reachable or facts.migration is None)
        return Health(
            statement=svc.statement,
            data_version=data.data_version,
            status="degraded" if degraded else "ok",
            version=VERSION,
            ready=bool(facts.reachable and loaded),
            database=facts,
            data=data,
            release=ReleaseFacts(
                repository=f"{OWNER}/{REPO}",
                tag_prefix=TAG_PREFIX,
                checked_at=check.get("checked_at"),
                newest=newest.get("tag"),
            ),
        )

    @app.get(
        "/v1/meta",
        response_model=Meta,
        tags=["service"],
        summary="The lock digests, the limits, the statement, the NVD notice and the advisory attribution",
        response_description="The facts this deployment serves under",
        responses=openapi.problem_responses(500),
    )
    def meta() -> Meta:
        state = svc.versions.state()
        loaded = state.loaded if state else None
        bundle = None
        locks: dict[str, JsonValue] = local_locks(svc.settings.root)
        quarantine: list[dict[str, JsonValue]] = []
        run_ledger: list[dict[str, JsonValue]] = []
        if loaded:
            sources = loaded.get("sources") or {}
            rules = (sources.get("quarantine") or {}).get("rules") if isinstance(sources, dict) else None
            quarantine = [r for r in rules or [] if isinstance(r, dict)]
            ledger = sources.get("ledger_recent") if isinstance(sources, dict) else None
            run_ledger = [r for r in ledger or [] if isinstance(r, dict)]
            bundle = BundleFacts(
                tag=loaded["tag"],
                manifest_sha256=loaded["manifest_sha256"],
                generated_at=loaded["generated_at"],
                lake_digest=loaded["lake_digest"],
                files=[
                    BundleFile(file=f["file"], sha256=f["sha256"], rows=f.get("rows"))
                    for f in loaded["files"]
                ],
                absent_columns=loaded.get("absent_columns") or {},
            )
            if loaded.get("locks"):
                locks = loaded["locks"]
        budgets = svc.settings.budgets
        return Meta(
            statement=svc.statement,
            data_version=svc.label(),
            version=VERSION,
            nvd_notice=NVD_NOTICE,
            attribution=[GHSA_ATTRIBUTION],
            repository=f"{OWNER}/{REPO}",
            locks=locks,
            bundle=bundle,
            quarantine=quarantine,
            run_ledger=run_ledger,
            limits=Limits(
                page_size_max=cves.PAGE_MAX,
                sbom_upload_max_bytes=budgets.sbom_upload_max_bytes,
                lookups_per_day=budgets.lookups_per_day,
                matches_per_day=budgets.matches_per_day,
                sync_calls_per_minute=CALLS_PER_MINUTE,
                storage_ceiling_mb=budgets.storage_ceiling_mb,
            ),
        )

    # CVEs ----------------------------------------------------------------------------------------

    @app.get(
        "/v1/cves/{cve_id}",
        summary="One CVE with every field, its source and since when; with as_of, as known that day",
        response_description="The CVE as known now, or at the end of the day asked",
        response_model=CveRecord,
        tags=["cves"],
        dependencies=looked_up,
        responses=openapi.problem_responses(*DATA_ERRORS),
    )
    def get_cve(
        cve_id: Annotated[
            str, Path(pattern=cves.CVE_ID_PATTERN, description="the CVE id", examples=["CVE-2021-44228"])
        ],
        as_of: Annotated[
            IsoDate | None,
            Query(description="the state at the end of this day (UTC), from facts known by then"),
        ] = None,
    ) -> CveRecord:
        with svc.connection() as conn:
            return cves.get_cve(conn, cve_id, as_of, statement=svc.statement, data_version=svc.label())

    @app.get(
        "/v1/cves",
        summary="A page of CVEs, newest published first, with filters and a cursor",
        response_description="One page of CVEs and the cursor to the next page",
        response_model=CvePage,
        tags=["cves"],
        dependencies=looked_up,
        responses=openapi.problem_responses(400, *DATA_ERRORS),
    )
    def list_cves(
        published_from: Annotated[IsoDate | None, Query(description="published on or after this day")] = None,
        published_to: Annotated[IsoDate | None, Query(description="published on or before this day")] = None,
        nvd_status: Annotated[
            str | None,
            Query(
                max_length=60,
                pattern=cves.TEXT_PATTERN,
                description="the current NVD status, exactly as the NVD writes it",
                examples=["Deferred"],
            ),
        ] = None,
        kev: Annotated[bool | None, Query(description="listed in CISA KEV")] = None,
        filer: Annotated[
            str | None,
            Query(
                max_length=120,
                pattern=cves.TEXT_PATTERN,
                description="the short name of the CNA that filed it, exactly",
            ),
        ] = None,
        filer_type: Annotated[
            str | None,
            Query(
                max_length=60,
                pattern=cves.TEXT_PATTERN,
                description="the filer group, by the rule in config/filers.yaml",
                examples=["vendor"],
            ),
        ] = None,
        cwe: Annotated[
            str | None, Query(pattern=cves.CWE_PATTERN, description="one of its CWEs", examples=["CWE-79"])
        ] = None,
        has_filer_score: Annotated[
            bool | None, Query(description="the filer gave a CVSS 3.1 or 4.0 score")
        ] = None,
        kev_added_from: Annotated[
            IsoDate | None, Query(description="added to CISA KEV on or after this day")
        ] = None,
        analyzed_from: Annotated[
            IsoDate | None, Query(description="the NVD status is Analyzed, since this day or later")
        ] = None,
        predicted_band: Annotated[
            Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] | None,
            Query(description="the band the Phase 2 model predicts, a prediction and never an NVD value"),
        ] = None,
        cursor: Annotated[
            str | None,
            Query(
                max_length=512,
                pattern=r"^[A-Za-z0-9_-]+$",
                description="next_cursor from the previous page, sent with the same filters",
            ),
        ] = None,
        limit: Annotated[int, Query(ge=1, le=cves.PAGE_MAX, description="CVEs per page")] = cves.PAGE_DEFAULT,
    ) -> CvePage:
        filters = cves.CveFilters(
            published_from=published_from,
            published_to=published_to,
            nvd_status=nvd_status,
            kev=kev,
            filer=filer,
            filer_type=filer_type,
            cwe=cves.normalize_cwe(cwe) if cwe else None,
            has_filer_score=has_filer_score,
            kev_added_from=kev_added_from,
            analyzed_from=analyzed_from,
            predicted_band=predicted_band,
        )
        with svc.connection() as conn:
            return cves.list_cves(
                conn, filters, cursor=cursor, limit=limit, statement=svc.statement, data_version=svc.label()
            )

    @app.get(
        "/v1/cves/{cve_id}/timeline",
        summary="The ruler events of a CVE, in time order",
        response_description="Every dated event of the CVE",
        response_model=Timeline,
        tags=["cves"],
        dependencies=looked_up,
        responses=openapi.problem_responses(*DATA_ERRORS),
    )
    def get_timeline(
        cve_id: Annotated[
            str, Path(pattern=cves.CVE_ID_PATTERN, description="the CVE id", examples=["CVE-2021-44228"])
        ],
    ) -> Timeline:
        with svc.connection() as conn:
            return cves.timeline(conn, cve_id, statement=svc.statement, data_version=svc.label())

    # The backlog, the products and the exposure --------------------------------------------------

    @app.get(
        "/v1/backlog",
        summary="The backlog questions Q1 to Q6, as the release carries them",
        response_description="The backlog values of the loaded release",
        response_model=Backlog,
        tags=["backlog"],
        dependencies=looked_up,
        responses=openapi.problem_responses(429, 500, 503),
    )
    def get_backlog() -> Backlog:
        with svc.connection() as conn:
            return exposure.backlog(conn, statement=svc.statement, data_version=svc.label())

    @app.get(
        "/v1/models",
        summary="The registered models, their chosen versions and the evidence of how each was judged",
        response_description="The registry export of the loaded release, or null when it carries none",
        response_model=ModelsDocument,
        tags=["predict"],
        dependencies=looked_up,
        responses=openapi.problem_responses(429, 500, 503),
    )
    def get_models() -> ModelsDocument:
        with svc.connection() as conn:
            document = predictions.load_models(conn)
        return ModelsDocument(
            statement=svc.statement,
            data_version=svc.label(),
            models=document,
            note=predictions.NOTE if document else "the loaded bundle carries no models",
        )

    @app.get(
        "/v1/products",
        summary="The six stand in products with their pins",
        response_description="The stand in products",
        response_model=Products,
        tags=["exposure"],
        dependencies=looked_up,
        responses=openapi.problem_responses(429, 500, 503),
    )
    def get_products() -> Products:
        with svc.connection() as conn:
            return exposure.list_products(conn, statement=svc.statement, data_version=svc.label())

    @app.get(
        "/v1/products/{product_id}/exposure",
        summary="The findings of one product at its pin or today, each CVE as known that day",
        response_description="The findings of the product on the day asked",
        response_model=Exposure,
        tags=["exposure"],
        dependencies=looked_up,
        responses=openapi.problem_responses(*DATA_ERRORS),
    )
    def get_exposure(
        product_id: Annotated[
            str,
            Path(
                pattern=PRODUCT_PATTERN,
                description="a stand in product, as GET /v1/products lists them",
                examples=["go-edge-service"],
            ),
        ],
        as_of: Annotated[
            str | None,
            Query(
                pattern=AS_OF_PATTERN,
                description="pin, today (the default) or a date: the snapshot on or before it",
            ),
        ] = None,
    ) -> Exposure:
        with svc.connection() as conn:
            return exposure.exposure(
                conn, product_id, as_of, statement=svc.statement, data_version=svc.label()
            )

    # Matching ------------------------------------------------------------------------------------

    @app.post(
        "/v1/match",
        summary="Match a CycloneDX or SPDX JSON SBOM; only its digest is kept",
        response_description="The findings for the SBOM, its counts and its digest",
        response_model=MatchResponse,
        tags=["match"],
        responses=openapi.problem_responses(400, 413, 415, 422, 429, 500, 503),
        openapi_extra={
            "requestBody": {
                "required": True,
                "description": "a CycloneDX JSON or SPDX 2 JSON document, up to the upload limit in /v1/meta",
                "content": {media: {"schema": SBOM_SCHEMA} for media in sorted(UPLOAD_TYPES)},
            }
        },
    )
    async def match_sbom(request: Request, response: Response) -> MatchResponse:
        limit = svc.settings.budgets.sbom_upload_max_bytes
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > limit:
            raise ProblemError(
                "payload-too-large", f"the upload limit is {limit} bytes; this body declares {declared}"
            )
        media = request.headers.get("content-type", "application/json").split(";")[0].strip().lower()
        if media not in UPLOAD_TYPES:
            raise ProblemError(
                "unsupported-media-type",
                f"send the SBOM as one of {', '.join(sorted(UPLOAD_TYPES))}, not {media or 'no type'}",
            )
        body = bytearray()
        async for chunk in request.stream():
            body.extend(chunk)
            if len(body) > limit:
                raise ProblemError("payload-too-large", f"the upload limit is {limit} bytes")
        budget = svc.require_budget()
        try:
            client, used, allowed = await run_in_threadpool(budget.charge, client_address(request), MATCHES)
        except sa.exc.SQLAlchemyError as err:
            raise database_problem(err) from err
        request.state.client = client
        response.headers.update(
            {"X-Budget-Limit": str(allowed), "X-Budget-Remaining": str(max(allowed - used, 0))}
        )
        sbom = matching.parse_sbom(bytes(body))
        at = datetime.now(UTC)
        started = time.perf_counter()
        run: matching.MatchRun | None = None
        status = "ok"
        try:
            run = await run_in_threadpool(matching.run_match, svc.matcher, sbom)
        except ProblemError as err:
            status = err.kind.slug
            raise
        except Exception:
            status = "internal"
            raise
        finally:
            elapsed = run.duration_ms if run else round((time.perf_counter() - started) * 1000.0, 1)

            def write() -> None:
                with svc.connection() as conn:
                    matching.log_match(
                        conn, at=at, sbom=sbom, client=client, status=status, duration_ms=elapsed, run=run
                    )
                    conn.commit()

            await run_in_threadpool(write)
        assert run is not None
        result = run.result
        return MatchResponse(
            statement=svc.statement,
            data_version=svc.label(),
            sbom=SbomSummary(
                sha256=sbom.sha256,
                bytes=sbom.size,
                format=sbom.format,
                spec_version=sbom.spec_version,
                components=len(sbom.components),
                with_purl=sbom.with_purl,
                without_purl=sbom.without_purl,
            ),
            engine=result.engine,
            as_of=run.as_of,
            findings=result.findings,
            counts=MatchCounts(
                findings=len(result.findings),
                distinct_cves=result.distinct_cves,
                components_matched=result.components_matched,
                advisories_read=result.advisories_read,
            ),
            duration_ms=run.duration_ms,
            stored=STORED,
        )

    # Predictions ---------------------------------------------------------------------------------

    @app.post(
        "/v1/predict",
        summary="Score a description and optional filer values with the ONNX floor and exploitation model",
        response_description="The predicted band with its set, and the exploitation score with its percentile",
        response_model=PredictResponse,
        tags=["predict"],
        responses=openapi.problem_responses(400, 413, 422, 429, 500, 503),
    )
    async def predict(body: PredictRequest, request: Request, response: Response) -> PredictResponse:
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > PREDICT_MAX_BYTES:
            raise ProblemError(
                "payload-too-large", f"a prediction request is at most {PREDICT_MAX_BYTES} bytes"
            )
        budget = svc.require_budget()
        budget_started = time.perf_counter()
        try:
            client, used, allowed = await run_in_threadpool(budget.charge, client_address(request), LOOKUPS)
        except sa.exc.SQLAlchemyError as err:
            raise database_problem(err) from err
        request.state.timings = [("budget", timing.elapsed_ms(budget_started, time.perf_counter()))]
        request.state.client = client
        response.headers.update(
            {"X-Budget-Limit": str(allowed), "X-Budget-Remaining": str(max(allowed - used, 0))}
        )
        made_at = datetime.now(UTC).replace(microsecond=0)
        score_started = time.perf_counter()
        try:
            values = await run_in_threadpool(svc.scorer.score, body, made_at)
        finally:
            request.state.timings.append(
                ("score", timing.elapsed_ms(score_started, time.perf_counter()))
            )
        return PredictResponse(
            statement=svc.statement,
            data_version=svc.label(),
            made_at=made_at,
            note=PREDICT_NOTE,
            values=values,
        )

    # The legacy report ---------------------------------------------------------------------------

    @app.get(
        "/v1/legacy/report.csv",
        summary="The customer's legacy nightly CSV, written from the findings",
        response_class=Response,
        tags=["legacy"],
        dependencies=looked_up,
        responses={
            200: {
                "description": "the legacy CSV, same columns, order, types and date format as the 2019 job",
                "content": {"text/csv": {"schema": {"type": "string"}}},
            },
            **openapi.problem_responses(429, 500, 503),
        },
    )
    def legacy_report(request: Request) -> Response:
        with svc.connection() as conn:
            text = legacy.report_csv(conn, svc.legacy)
        headers = {
            "Content-Disposition": 'attachment; filename="report.csv"',
            "X-Unscheduled-Statement": svc.statement,
            **getattr(request.state, "budget_headers", {}),
        }
        return Response(text, media_type="text/csv; charset=utf-8", headers=headers)

    # The sync ------------------------------------------------------------------------------------

    sync_doc = openapi.problem_responses(409, 429, 500, 502, 503, 507)
    sync_text = (
        "One bounded step of loading the newest serving release of "
        f"{OWNER}/{REPO} into the database. It takes no input. Call it until status is done or current; "
        "status more means call again. GET serves the Vercel cron, which only sends GET."
    )

    def run_sync() -> SyncResponse:
        outcome = svc.sync().run_once()
        chunk = outcome.chunk
        return SyncResponse(
            statement=svc.statement,
            data_version=svc.label(),
            status=outcome.status,
            detail=outcome.detail,
            target=outcome.target,
            step=outcome.step,
            step_index=outcome.step_index,
            steps=outcome.steps,
            chunk=SyncChunk(
                table=chunk.table,
                offset=chunk.offset,
                rows_in=chunk.rows_in,
                rows_changed=chunk.rows_changed,
                rows_total=chunk.rows_total,
            )
            if chunk
            else None,
            chunks_done=outcome.chunks_done,
            chunks_total=outcome.chunks_total,
            storage_bytes=outcome.storage_bytes,
            storage_ceiling_bytes=outcome.storage_ceiling_bytes,
            checked_release=outcome.checked_release,
        )

    @app.post(
        "/internal/sync",
        response_model=SyncResponse,
        tags=["sync"],
        operation_id="sync_post",
        summary="Load the next step of the newest serving release",
        response_description="What this call did: current, more or done",
        description=sync_text,
        responses=sync_doc,
    )
    def sync_post() -> SyncResponse:
        return run_sync()

    @app.get(
        "/internal/sync",
        response_model=SyncResponse,
        tags=["sync"],
        operation_id="sync_get",
        summary="Load the next step of the newest serving release (the cron)",
        response_description="What this call did: current, more or done",
        description=sync_text,
        responses=sync_doc,
    )
    def sync_get() -> SyncResponse:
        return run_sync()

    # The agent (Phase 3, step 14) ------------------------------------------------------------------

    def past_day(as_of: date | None) -> None:
        if as_of is not None and as_of >= svc.clock().date():
            raise ProblemError(
                "invalid-request",
                "as_of must be a day that has already ended in UTC",
                errors=[FieldError(location="as_of", message="a day before today, UTC")],
            )

    def view(payload: dict[str, Any]) -> RunView:
        return RunView.model_validate({**payload, "statement": svc.statement, "data_version": svc.label()})

    @app.post(
        "/v1/triage",
        response_model=RunView,
        tags=["agent"],
        summary="Start a triage run for one CVE, now or as of a past day, to its first approval",
        response_description="The run at its first interrupt: the drafts with their checks, what waits, the costs",
        description=TRIAGE_TEXT,
        dependencies=looked_up,
        responses=openapi.problem_responses(404, 422, 429, 500, 503),
    )
    def post_triage(body: TriageRequest, request: Request) -> RunView:
        from unscheduled_api import triage

        past_day(body.as_of)
        budget = svc.require_budget()
        with database_errors():
            _client, mine, everyone = budget.tally(client_address(request), TRIAGE)
            reason = triage.floor_reason(mine, everyone, triage.serving(svc.settings.root))
            return view(svc.triage().start(body.cve_id, body.as_of, reason=reason))

    @app.get(
        "/v1/runs",
        response_model=RunList,
        tags=["agent"],
        summary="The newest triage runs, newest first",
        response_description="The runs with their status and the hashes of their drafts",
        dependencies=looked_up,
        responses=openapi.problem_responses(422, 429, 500, 503),
    )
    def get_runs(
        limit: Annotated[int, Query(ge=1, le=100, description="how many runs, at most 100")] = 25,
    ) -> RunList:
        with database_errors():
            runs = svc.triage().runs(limit)
        return RunList.model_validate({"runs": runs, "statement": svc.statement, "data_version": svc.label()})

    @app.get(
        "/v1/runs/{run_id}",
        response_model=RunView,
        tags=["agent"],
        summary="One triage run: its state, the claims with their checks, the costs per node",
        response_description="The run as it stands",
        dependencies=looked_up,
        responses=openapi.problem_responses(404, 422, 429, 500, 503),
    )
    def get_run(
        run_id: Annotated[str, Path(pattern=RUN_PATTERN, description="the run id POST /v1/triage answered")],
    ) -> RunView:
        with database_errors():
            return view(svc.triage().read(run_id))

    @app.post(
        "/v1/approvals",
        response_model=RunView,
        tags=["agent"],
        summary="A person's decision on a draft, named by its hash, with the approver's token",
        response_description="The run after the decision",
        description=APPROVAL_TEXT,
        responses=openapi.problem_responses(403, 404, 422, 500, 503),
    )
    def post_approval(body: ApprovalRequest, request: Request) -> RunView:
        header = request.headers.get("authorization", "")
        scheme, _, credential = header.partition(" ")
        token = credential.strip() if scheme.lower() == "bearer" and credential.strip() else None
        with database_errors():
            return view(
                svc.triage().decide(body.run_id, body.kind, body.sha256, body.decision, token, body.by)
            )

    @app.get(
        "/v1/labels",
        response_model=LabelList,
        tags=["agent"],
        summary="The drafts to label for the judge, each with the label that counts",
        response_description="The forty development drafts, without the configuration that wrote each",
        dependencies=counted_only,
        responses=openapi.problem_responses(429, 500, 503),
    )
    def get_labels() -> LabelList:
        with database_errors(), svc.connection() as conn:
            found = labels.listing(conn, svc.settings.schema, svc.settings.root)
        return LabelList.model_validate({**found, "statement": svc.statement, "data_version": svc.label()})

    @app.post(
        "/v1/labels",
        response_model=LabelResult,
        tags=["agent"],
        summary="A label on a draft for the judge, named by its hash, with the approver's token",
        response_description="The draft with the label that now counts, and how many are labelled",
        description=LABEL_TEXT,
        responses=openapi.problem_responses(403, 404, 422, 500, 503),
    )
    def post_label(body: LabelRequest, request: Request) -> LabelResult:
        header = request.headers.get("authorization", "")
        scheme, _, credential = header.partition(" ")
        token = credential.strip() if scheme.lower() == "bearer" and credential.strip() else None
        with database_errors(), svc.connection() as conn, conn.begin():
            item = labels.record(
                conn,
                svc.settings.schema,
                svc.settings.root,
                draft_id=body.draft_id,
                sha256=body.sha256,
                usable=body.usable,
                reason=body.reason,
                by=body.by,
                token=token,
            )
        return LabelResult.model_validate({**item, "statement": svc.statement, "data_version": svc.label()})

    @app.get(
        "/v1/search",
        response_model=SearchResults,
        tags=["agent"],
        summary="Ranked chunks of the advisory corpus as it was known at the end of a past day",
        response_description="The chunks, best first, each marked as untrusted text",
        dependencies=looked_up,
        responses=openapi.problem_responses(422, 429, 500, 503),
    )
    def get_search(
        q: Annotated[
            str,
            Query(
                min_length=1, max_length=2000, pattern=r"^[^\x00]+$", description="the words to search for"
            ),
        ],
        as_of: Annotated[
            IsoDate, Query(description="a past day; only what was known by its end is searched")
        ],
        limit: Annotated[int, Query(ge=1, le=50, description="how many chunks, at most 50")] = 10,
    ) -> SearchResults:
        from unscheduled_api import triage

        past_day(as_of)
        with database_errors():
            results = svc.triage().search(q, as_of, limit)
        return SearchResults.model_validate(
            {
                "query": q,
                "as_of": as_of,
                "configuration": triage.CONFIGURATION,
                "results": results,
                "statement": svc.statement,
                "data_version": svc.label(),
            }
        )

    return app
