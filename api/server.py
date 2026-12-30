"""
Optional REST API: scan a file over HTTP (for a mail gateway, a SOAR playbook, a
ticketing system, or a web front-end).

    pip install -e ".[api]"
    AEGIS_API_TOKEN=$(python -c "import secrets;print(secrets.token_urlsafe(32))") aegis-api
    curl -H "Authorization: Bearer $AEGIS_API_TOKEN" -F file=@invoice.docx http://127.0.0.1:8765/scan

Endpoints
    GET  /health        liveness (no token)
    GET  /version       engine, registry and schema versions
    GET  /schema        the JSON schema of a result
    GET  /ready         200 when a scan would be correct and complete, else 503
    GET  /metrics       counters (files, files/s, verdicts, layer errors, rejections,
                        worker starts); ?format=prometheus for the Prometheus text format
    POST /scan          multipart "file" -> one result (api/scan_result.schema.json);
                        503 when isolated scan workers cannot start (fail closed)

Security
  * A bearer token is required for everything except /health; the server refuses
    to start without one. Tokens are compared in constant time.
  * Binds to 127.0.0.1 by default; put it behind a TLS reverse proxy to expose it.
    With AEGIS_API_SOCKET it listens on that Unix socket instead (the Docker
    deployment: the analysis container has no network interface at all).
  * Abuse limits (api/limits.py): uploads over AEGIS_API_MAX_UPLOAD_MB are
    refused before they are parsed (413); every request is first limited per
    IP address (AEGIS_API_IP_RATE_PER_MINUTE, AEGIS_API_IP_BURST), before the
    token is checked; a request with a valid token is then limited per IP
    address and token (AEGIS_API_RATE_PER_MINUTE, AEGIS_API_BURST) (429); at
    most AEGIS_API_MAX_CONCURRENT_SCANS scans run at once (503). Behind a
    reverse proxy set AEGIS_API_TRUST_PROXY=1. TLS: see docs/DEPLOYMENT.md.
  * Uploads are size-limited, written to a private temporary folder with a
    generated name (the client's file name is only used for its extension and
    for display), scanned, and deleted.
  * Each scan runs in an isolated worker process with a time and memory limit
    (engine/workers.py), so a hostile upload cannot hang or crash the service.
    When workers cannot start, /scan answers 503 and nothing is parsed in this
    process; /ready turns 503 from the live worker-start counters.
  * The file is never executed; nothing is sent to third parties unless the
    operator configured VirusTotal / an LLM / a sandbox.
"""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import hmac
import logging
import os
import queue
import re
import shutil
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile as FormFile
from starlette.formparsers import MultiPartParser

from api import SCHEMA_VERSION, load_schema
from api.limits import SAFE_EXT as _SAFE_EXT
from api.limits import (
    AuthGuard,
    BodyLimit,
    RateLimit,
    ScanSlots,
    TokenBuckets,
    check_token_characters,
    client_ip,
    client_key,
)
from api.limits import env_number as _env_number
from engine.metrics import METRICS
from engine.readiness import readiness
from engine.workers import ISOLATION_UNAVAILABLE, IsolationUnavailable

MAX_UPLOAD_MB = _env_number("AEGIS_API_MAX_UPLOAD_MB", 50, positive=True)
# RV-S4: the scan slot is taken before the body is read (M4), so the body must
# arrive within this time; a stalled upload otherwise held its slot for good
UPLOAD_SECONDS = _env_number("AEGIS_API_UPLOAD_SECONDS", 600, positive=True)
MULTIPART_OVERHEAD = 64 * 1024              # form boundaries and headers around the file
logger = logging.getLogger("RansomwareScanner")


def upload_extension(name: str) -> str:
    """The upload's extension, kept only when plain. M24: taken from the name
    Windows saves, so "invoice.pdf.js." is scanned as a script."""
    ext = Path(name.rstrip(". ") or ".").suffix
    return ext.lower() if _SAFE_EXT.match(ext) else ""



def stored_name(name: str, ext: str) -> str:
    """The upload's name inside its private work folder. The scanner reads the
    top-level name itself (M30: a right-to-left override), so the client's name is
    kept when it is a plain file name ending in the scanned extension; otherwise
    `upload<ext>` as before."""
    from detectors.container_extractor import not_a_device, windows_name
    stem = name[:len(name) - len(ext)]
    try:
        size = len(name.encode("utf-8"))
    except UnicodeEncodeError:
        size = 0
    plain = (0 < size <= 200 and bool(stem.strip(". ")) and not re.search(r"[\x00-\x1f\x7f\\:]", name)
             and name == windows_name(name) and name == not_a_device(name)
             and Path(name).suffix.lower() == ext)
    if plain:
        return stem + ext
    # AR-3: a long or unusual name still carries its right-to-left override to M30
    from detectors.container_extractor import RTLO
    return f"upload{RTLO}{ext}" if RTLO in name else f"upload{ext}"


def _without_work_path(value: Any, path: str, display: str) -> Any:
    """L-A1: the upload is scanned under a temporary work folder; member names,
    evidence and messages show the client's file name instead of that path."""
    folder, member = os.path.dirname(path) + os.sep, os.path.basename(path) + "!/"
    if isinstance(value, str):
        if folder in value:
            value = value.replace(path, display).replace(folder, "")
        return value.replace(member, display + "!/") if member in value else value
    if isinstance(value, dict):
        return {k: _without_work_path(v, path, display) for k, v in value.items()}
    if isinstance(value, list):
        return [_without_work_path(v, path, display) for v in value]
    return value

class _ScanService:
    """Owns the scanner and runs each upload isolated (or in-process for tests).

    Every upload gets a fresh worker process, so a file that compromises a parser
    cannot touch another upload. Starting one (process + scanner) takes about 1.4 s,
    so `spares` workers are started ahead and replaced in the background after use:
    one idle worker per scan slot, each used for exactly one file. A spare joins
    the queue only once it is ready; a failed start is retried with a growing
    pause until it succeeds, so the count returns to its target (PR-11)."""

    SPARE_READY_SECONDS = 120.0
    SPARE_RETRY_MAX_SECONDS = 60.0
    SPARE_CLOSE_SECONDS = 6.0  # one readiness poll and the worker's bounded join

    def __init__(self, config: Dict, isolate: bool = True, spares: int = 0):
        from engine.scanner import RansomwareScanner
        # CR-55: whatever is sent here came from another computer, and nothing at its path says so
        self.config = dict(config, _uploads=True)
        self.scanner = RansomwareScanner(self.config)
        self.isolate = isolate
        self._lock = threading.Condition()
        self._starting = 0
        self._closed = threading.Event()
        self._spares: queue.SimpleQueue[Any] = queue.SimpleQueue()
        self._warm: Tuple[bool, str] = (True, "not checked yet")
        self._warm_starts = 0
        for _ in range(spares if isolate else 0):
            self._refill()

    def _memory_mb(self) -> int:
        return int(self.config.get("worker_memory_mb", 2048))

    def _refill(self) -> None:
        def start() -> None:
            with self._lock:
                if self._closed.is_set():
                    return
                self._starting += 1
            try:
                fill()
            finally:
                with self._lock:
                    self._starting -= 1
                    self._lock.notify_all()

        def fill() -> None:
            from engine.workers import start_worker, wait_ready
            pause = 1.0
            while not self._closed.is_set():
                try:
                    w = start_worker(self.scanner, self._memory_mb())
                except Exception as e:      # counted like any failed start
                    METRICS.worker_start(False, reason=f"{type(e).__name__}: {e}")
                    w = None
                if w is not None and wait_ready(w, self.SPARE_READY_SECONDS, self._closed):
                    # No queue insertion may slip past the final drain.
                    with self._lock:
                        if not self._closed.is_set():
                            self._spares.put(w)
                            return
                    self._stop_spare(w)
                    return
                if self._closed.is_set():
                    return
                logger.warning("Could not start a spare scan worker; retrying in %.0fs.", pause)
                self._closed.wait(pause)
                pause = min(pause * 2, self.SPARE_RETRY_MAX_SECONDS)
        threading.Thread(target=start, name="aegis-spare-worker", daemon=True).start()

    def _take_spare(self) -> Any:
        while True:
            try:
                spare = self._spares.get_nowait()
            except queue.Empty:
                return None
            if spare.proc.is_alive():
                return spare
            spare.kill()                    # ended while idle: replace it, do not use it
            if not self._closed.is_set():
                self._refill()

    def spare_count(self) -> int:
        return self._spares.qsize()

    @staticmethod
    def _stop_spare(spare: Any) -> None:
        try:
            spare.kill()
        except Exception as exc:
            logger.error("Could not stop a spare scan worker (%s).", type(exc).__name__)

    def close(self) -> None:
        """Stop the idle spares (their temp folders go with them)."""
        with self._lock:
            self._closed.set()
            if not self._lock.wait_for(lambda: not self._starting, self.SPARE_CLOSE_SECONDS):
                logger.warning("%d spare worker start(s) still pending at shutdown.", self._starting)
        while True:
            try:
                spare = self._spares.get_nowait()
            except queue.Empty:
                return
            self._stop_spare(spare)

    def scan(self, path: str, display: str) -> Dict:
        """One upload; raises IsolationUnavailable when no isolated worker could
        start (the file was not parsed anywhere)."""
        if not self.isolate:
            result = self.scanner.scan_file(path)
        else:
            from engine.workers import ISOLATION_TEXT, IsolationUnavailable, scan_isolated
            box: Dict = {}
            spare = self._take_spare()
            try:
                unscanned = scan_isolated(self.scanner, [path], 1,
                                          float(self.config.get("scan_timeout_seconds", 300)),
                                          self._memory_mb(),
                                          lambda i, p, r: box.setdefault("r", r), spare=spare)
            finally:
                if spare is not None:           # RV-S3: replaced even when the scan raised
                    self._refill()
            if unscanned:
                raise IsolationUnavailable(ISOLATION_TEXT)
            result = box["r"]
        result = _without_work_path(result, path, display)
        result["file_path"] = display
        result["file_name"] = display
        return result

    def warm_up(self) -> Tuple[bool, str]:
        """Prove isolated workers start and finish a scan: one small text file, once,
        at start-up (a readiness probe must not spawn a process each time)."""
        self._warm = self._warm_up()
        self._warm_starts = METRICS.worker_starts_ok()
        return self._warm

    def _warm_up(self) -> Tuple[bool, str]:
        if not self.isolate:
            return True, "in-process scans (isolation off)"
        from engine.workers import IsolationUnavailable
        work = Path(tempfile.mkdtemp(prefix="aegis_warmup_"))
        try:
            sample = work / "warmup.txt"
            sample.write_text("Aegis Sentinel readiness check\n", encoding="utf-8")
            result = self.scan(str(sample), "warmup.txt")
        except IsolationUnavailable as e:
            return False, f"warm-up scan: {e}"
        except Exception as e:  # the worker machinery itself is broken
            return False, f"warm-up scan raised {type(e).__name__}"
        finally:
            shutil.rmtree(work, ignore_errors=True)
        failed = (result.get("scan_results") or {}).get("scan_failed")
        if failed:
            return False, f"warm-up scan failed: {failed.get('reason', 'unknown')}"
        return True, "isolated workers start"

    def workers_check(self) -> Tuple[bool, str]:
        """The live `workers` readiness check (PR-11): failing while the latest
        worker start failed, and while a failed warm-up has not been followed by
        a successful start."""
        if not self.isolate:
            return True, "in-process scans (isolation off)"
        ok, detail = METRICS.worker_health()
        if not ok:
            return ok, detail
        if not self._warm[0] and METRICS.worker_starts_ok() <= self._warm_starts:
            return self._warm
        return ok, detail


def _scan_or_503(service: _ScanService, path: str, name: str) -> Dict:
    """Fail closed (D-E): no isolated worker, no scan - 503 with a JSON error."""
    try:
        return service.scan(path, name)
    except IsolationUnavailable as e:
        METRICS.reject(ISOLATION_UNAVAILABLE)
        raise HTTPException(status_code=503, detail=str(e),
                            headers={"Retry-After": "30"}) from e


class _Alerts:
    """E-mail alerts for API results (F4, D-C): in Docker the intel service sends
    them, so this side holds no SMTP setting. Queued in the outbox (retried every
    minute), sent off the request thread. Webhooks stay a desktop/CLI output."""

    def __init__(self, config: Dict):
        from core.mailer import email_configured
        self.config = dict(config, webhook_url="", console_url="")
        from core.intel_client import intel_configured
        self.enabled = intel_configured(self.config) or email_configured(self.config)
        if self.enabled:
            threading.Thread(target=self._retry, name="aegis-alert-outbox", daemon=True).start()

    def submit(self, result: Dict) -> None:
        if not self.enabled:
            return
        from core.outbox import queue_and_send, results_alerts
        alerts = results_alerts([result])        # plus an incomplete-scan notice (L-D7 ii)
        threading.Thread(target=queue_and_send, args=(alerts, self.config),
                         name="aegis-alert", daemon=True).start()

    def _retry(self) -> None:
        import time

        from core.outbox import flush_pending
        while True:
            time.sleep(60)
            flush_pending(self.config)


class _Auth:
    """Bearer-token check with the failed-attempt policy (api/limits.py): a locked
    address is refused before the compare, a wrong token counts against the
    address, a valid token then has its own quota."""

    def __init__(self, token: str, trust_proxy: bool):
        self.token, self.trust_proxy = token, trust_proxy
        self.guard = AuthGuard(int(_env_number("AEGIS_API_AUTH_FAILURES", 5)),
                               # AR-2: 0 switched the lockout off, like the nan of L-E2
                               _env_number("AEGIS_API_AUTH_WINDOW_SECONDS", 300, positive=True),
                               _env_number("AEGIS_API_AUTH_LOCKOUT_SECONDS", 900, positive=True))
        self.quota = TokenBuckets(_env_number("AEGIS_API_RATE_PER_MINUTE", 60),
                                  int(_env_number("AEGIS_API_BURST", 10)))

    def token_ok(self, authorization: str) -> bool:
        scheme, _, given = authorization.partition(" ")
        return scheme.lower() == "bearer" and hmac.compare_digest(given.encode(),
                                                                   self.token.encode())

    @staticmethod
    def _too_many(detail: str, wait: float) -> HTTPException:
        return HTTPException(status_code=429, detail=detail,
                             headers={"Retry-After": str(max(1, int(wait + 0.999)))})

    def problem(self, request: Request, authorization: str) -> Optional[HTTPException]:
        """None when the request may go on; otherwise the answer to send."""
        ip = client_ip(request.scope, self.trust_proxy)
        wait = self.guard.locked_for(ip)
        if wait > 0:                                   # before the compare
            METRICS.reject("auth_locked")
            return self._too_many("too many failed authentication attempts", wait)
        if not self.token_ok(authorization):
            if self.guard.failure(ip):
                logger.warning("API: %s locked out after repeated wrong bearer tokens", ip,
                               extra={"event": "auth_lockout", "client": ip})
            METRICS.reject("auth_failed")
            return HTTPException(status_code=401, detail="missing or wrong bearer token",
                                 headers={"WWW-Authenticate": "Bearer"})
        self.guard.success(ip)
        wait = self.quota.take(client_key(request.scope, self.trust_proxy))
        if wait > 0:
            METRICS.reject("rate_limited")
            return self._too_many("too many requests", wait)
        return None


class _ScanForm(MultiPartParser):
    """A returned form can omit the unfinished last part at end of stream."""
    complete = False

    def on_end(self) -> None:
        super().on_end()
        self.complete = True

    def close_spools(self) -> None:
        # Starlette tracks every opened file here, including files that never
        # reach FormData. Older versions clean up only some parser failures.
        for spool in self._files_to_close_on_error:
            if not spool.closed:
                spool.close()


async def _scan_upload(request: Request, service: _ScanService, alerts: _Alerts) -> Dict:
    """M4: parse the multipart body (after authentication), store the file in a
    work folder of its own and scan it. Starlette's spooled copies are closed
    and the work folder removed whatever happens."""
    media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type != "multipart/form-data":
        raise HTTPException(status_code=422, detail="a file field named 'file' is required")
    parser = _ScanForm(request.headers, request.stream(), max_files=1, max_fields=10)
    try:
        try:
            form = await asyncio.wait_for(parser.parse(), UPLOAD_SECONDS)
        except asyncio.TimeoutError:
            METRICS.reject("upload_timeout")
            raise HTTPException(status_code=408, detail=f"the upload did not arrive within "
                                                         f"{UPLOAD_SECONDS:g} s") from None
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=400, detail="the body is not a multipart form") from None
        if not parser.complete:
            raise HTTPException(status_code=400, detail="incomplete multipart form")
        upload = form.get("file")
        if not isinstance(upload, FormFile):
            raise HTTPException(status_code=422, detail="a file field named 'file' is required")
        return await run_in_threadpool(_store_and_scan, upload, service, alerts)
    finally:
        parser.close_spools()


def _store_and_scan(upload: Any, service: _ScanService, alerts: _Alerts) -> Dict:
    full = Path(upload.filename or "upload").name or "upload"
    name = full[:200]                     # shown; AR-3: the checks use the whole name
    ext = upload_extension(full)
    work = Path(tempfile.mkdtemp(prefix="aegis_api_"))
    try:
        target = work / stored_name(full, ext)
        file_limit = int(MAX_UPLOAD_MB * 1024 * 1024)   # checked again on the file itself
        written = 0
        with open(target, "wb") as out:
            while True:
                chunk = upload.file.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > file_limit:
                    METRICS.reject("too_large")
                    raise HTTPException(status_code=413,
                                        detail=f"file larger than {MAX_UPLOAD_MB:g} MB")
                out.write(chunk)
        result = _scan_or_503(service, str(target), name)
        METRICS.record_result(result)
        alerts.submit(result)
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


def create_app(config: Optional[Dict] = None, token: Optional[str] = None,
               isolate: bool = True) -> FastAPI:
    from engine.config import CONFIG, ENGINE_VERSION
    from engine.validation import check_config
    check_config(config or CONFIG, env_problems=None if config is None else ())
    if token is None:                 # AEGIS_API_TOKEN, or AEGIS_API_TOKEN_FILE (a Docker secret)
        from engine.secret_store import from_environment
        token = from_environment("AEGIS_API_TOKEN") or ""
        if not token and os.getenv("AEGIS_API_TOKEN_FILE"):
            # a configured secret file that is missing or empty must not fall back to
            # another token (an old value in the environment or .env)
            raise RuntimeError("AEGIS_API_TOKEN_FILE is set but cannot be read or is empty")
        token = token or os.getenv("AEGIS_API_TOKEN", "")
    if not token or len(token) < 16:
        raise RuntimeError("Set AEGIS_API_TOKEN to a random value of at least 16 characters.")
    check_token_characters("AEGIS_API_TOKEN", token)
    concurrent = int(_env_number("AEGIS_API_MAX_CONCURRENT_SCANS", 2))
    service = _ScanService(config or CONFIG, isolate=isolate,
                           spares=int(_env_number("AEGIS_API_SPARE_WORKERS", concurrent)))
    alerts = _Alerts(config or CONFIG)
    atexit.register(service.close)
    start = readiness(service.scanner, service.warm_up())
    if start["ready"]:
        logger.info("Ready (%s profile).", start["profile"], extra={"event": "ready"})
    else:
        logger.warning("Not ready (%s profile): %s", start["profile"], "; ".join(start["problems"]),
                       extra={"event": "not_ready", "problems": start["problems"]})
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        # CR-21: uvicorn re-raises SIGTERM after its shutdown, so atexit never runs;
        # the spare workers (and their folders) are stopped here. app.state.service,
        # not the local name, so tooling and tests that replace it are honoured.
        yield
        app.state.service.close()

    app = FastAPI(title="Aegis Sentinel API", version=ENGINE_VERSION,
                  docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.service = service                  # for operators' tooling and the tests
    limit = int(MAX_UPLOAD_MB * 1024 * 1024)
    slots = ScanSlots(concurrent)
    trust_proxy = os.getenv("AEGIS_API_TRUST_PROXY", "").strip().lower() in ("1", "true", "yes")
    app.add_middleware(BodyLimit, max_bytes=limit + MULTIPART_OVERHEAD)
    # 1. every request, before authentication: a bucket per IP address
    app.add_middleware(RateLimit, buckets=TokenBuckets(
        _env_number("AEGIS_API_IP_RATE_PER_MINUTE", 120), int(_env_number("AEGIS_API_IP_BURST", 30))),
        trust_proxy=trust_proxy)
    auth = _Auth(token, trust_proxy)
    auth_problem = auth.problem

    def require_token(request: Request, authorization: str = Header(default="")) -> None:
        problem = auth_problem(request, authorization)
        if problem is not None:
            raise problem

    @app.get("/health")
    def health() -> Dict:
        """The process is alive (not: it can scan correctly - that is /ready)."""
        return {"status": "ok"}

    @app.get("/ready")
    def ready(request: Request, authorization: str = Header(default="")) -> JSONResponse:
        """200 when a scan would be correct and complete, else 503. Without the token
        only the yes/no is shown; the checks and layer states need it. A token sent
        here goes through the same failed-attempt policy as everywhere else, so the
        details cannot be used to guess tokens."""
        detailed = False
        if authorization:
            problem = auth_problem(request, authorization)
            if problem is not None and problem.status_code == 429:
                raise problem
            detailed = problem is None
        report = readiness(service.scanner, service.workers_check())
        body = report if detailed else {"ready": report["ready"]}
        return JSONResponse(body, status_code=200 if report["ready"] else 503)

    @app.get("/version", dependencies=[Depends(require_token)])
    def version() -> Dict:
        pv = service.scanner.provenance
        return {"engine": ENGINE_VERSION, "schema": SCHEMA_VERSION,
                "registry": service.scanner.scoring.registry.version,
                "rules": pv["rules"], "profile": pv["profile"],
                "external_services": pv["external_services"]}

    @app.get("/schema", dependencies=[Depends(require_token)])
    def schema() -> Dict:
        return load_schema()

    @app.get("/metrics", dependencies=[Depends(require_token)])
    def metrics(format: str = "json"):
        if format == "prometheus":
            return PlainTextResponse(METRICS.prometheus(),
                                     media_type="text/plain; version=0.0.4")
        return METRICS.snapshot()

    @app.post("/scan", dependencies=[Depends(require_token)])
    async def scan(request: Request) -> Dict:
        """M4: the upload is parsed here, after require_token and the busy check. A
        `File(...)` parameter would be read and spooled to disk by FastAPI before
        the route's dependencies run, so an unauthenticated client could make the
        server read up to the size limit."""
        if not slots.try_acquire():
            raise HTTPException(status_code=503, detail="scanner busy, retry shortly",
                                headers={"Retry-After": "5"})
        try:
            return await _scan_upload(request, service, alerts)
        finally:
            slots.release()

    return app


def main() -> None:
    import uvicorn

    from engine.config import init_runtime
    from engine.validation import ConfigError
    init_runtime()
    # AR-1: these two were read at import, before init_runtime() loaded .env
    global MAX_UPLOAD_MB, UPLOAD_SECONDS
    try:
        MAX_UPLOAD_MB = _env_number("AEGIS_API_MAX_UPLOAD_MB", 50, positive=True)
        UPLOAD_SECONDS = _env_number("AEGIS_API_UPLOAD_SECONDS", 600, positive=True)
        app = create_app()           # fails fast on a bad token or configuration
    except (ConfigError, RuntimeError) as e:
        raise SystemExit(f"aegis-api: {e}") from e
    socket_path = os.getenv("AEGIS_API_SOCKET", "")
    if socket_path:              # Docker: the TLS proxy connects over a shared volume
        uvicorn.run(app, uds=socket_path, workers=1)
        return
    host = os.getenv("AEGIS_API_HOST", "127.0.0.1")
    port = int(os.getenv("AEGIS_API_PORT", "8765"))
    uvicorn.run(app, host=host, port=port, workers=1)


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()
    main()
