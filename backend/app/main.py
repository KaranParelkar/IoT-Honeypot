"""Read API + WebSocket + static dashboard + EDR feed.

The collector and the local-LLM analyzer run inside this process as daemon
threads, so a single container serves the UI, the REST endpoints, the live
event stream and the EDR pull API:

    docker compose --profile core up -d
    http://<honeypot-ip>:8000/
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import __version__, db, edr
from .analyzer import Analyzer
from .broadcast import broadcaster
from .collector import Collector
from .config import settings
from .llm import OllamaClient
from .parsers import LOG_FILES
from .personas import by_decoy
from .rules import RuleEngine, default_rules_path

logging.basicConfig(
    level=getattr(logging, settings.log_level, logging.INFO),
    format="%(asctime)s %(levelname)s %(name)s :: %(message)s",
)
log = logging.getLogger("honeypot.api")

DECOY_LOG_NAMES = {decoy: rel for rel, decoy in LOG_FILES}

collector: Collector | None = None
analyzer: Analyzer | None = None
rules: RuleEngine = RuleEngine()
_stop = threading.Event()


@asynccontextmanager
async def lifespan(app: FastAPI):
    global collector, analyzer, rules
    db.init_db(settings.db_path)
    broadcaster.attach(asyncio.get_running_loop())

    rules_path = settings.rules_path if str(settings.rules_path) not in {"", "."} else default_rules_path()
    rules = RuleEngine.load(Path(rules_path))

    store = db.Store(settings.db_path)
    collector = Collector(store, broadcaster, rules=rules)
    collector_thread = threading.Thread(
        target=collector.run, args=(_stop,), name="collector", daemon=True
    )
    collector_thread.start()

    client = OllamaClient(
        base_url=settings.llm_base_url,
        model=settings.llm_model,
        timeout_s=settings.llm_timeout_s,
        enabled=settings.llm_enabled,
    )
    analyzer = Analyzer(
        # Same Store instance as the collector: one writer, one lock, one file.
        store=store,
        client=client,
        interval_s=settings.llm_interval_s,
        min_score=settings.llm_min_score,
        window_min=settings.llm_window_min,
        max_ips=settings.llm_max_ips,
    )
    analyzer_thread = threading.Thread(target=analyzer.run, args=(_stop,), name="analyzer", daemon=True)
    analyzer_thread.start()

    log.info(
        "api ready; static=%s rules=%d llm=%s edrAuth=%s",
        settings.static_dir or "(none)",
        len(rules.rules),
        f"{settings.llm_model}" if settings.llm_enabled else "disabled",
        "token" if settings.edr_api_token else "open",
    )

    try:
        yield
    finally:
        _stop.set()
        collector_thread.join(timeout=5)
        analyzer_thread.join(timeout=5)


app = FastAPI(title="IoT Honeypot API", version=__version__, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # lab-only deployment; the host firewall is the boundary
    allow_methods=["GET"],
    allow_headers=["*"],
)


def _limit(value: int, maximum: int = 5000) -> int:
    return max(1, min(int(value), maximum))


def require_edr_token(
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
) -> None:
    """Optional bearer/API-key gate for the EDR surface only.

    No token configured means open, which is correct on an isolated lab VLAN.
    Once EDR_API_TOKEN is set, every /api/edr/* call needs it.
    """
    expected = settings.edr_api_token
    if not expected:
        return
    supplied = ""
    if authorization and authorization.lower().startswith("bearer "):
        supplied = authorization[7:].strip()
    elif x_api_key:
        supplied = x_api_key.strip()
    if not supplied or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="invalid or missing EDR token")


EDR_AUTH = [Depends(require_edr_token)]


@app.get("/api/health")
def health() -> dict[str, Any]:
    try:
        total = db.count_events(settings.db_path, 0)
        detections = db.count_detections(settings.db_path)
        db_ok = True
    except Exception as exc:  # pragma: no cover - only when the db is unreadable
        log.warning("health: db error %s", exc)
        total, detections, db_ok = 0, 0, False
    return {
        "status": "ok" if db_ok else "degraded",
        "version": __version__,
        "dbPath": str(settings.db_path),
        "dbOk": db_ok,
        "events": total,
        "detections": detections,
        "collector": collector.status() if collector else {"running": False},
        "rules": rules.status(),
        "llm": analyzer.status() if analyzer else {"running": False},
        "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


@app.get("/api/devices")
def devices() -> dict[str, Any]:
    """The deception inventory: what recon sees, with vendor MACs and IPs."""
    from .personas import as_dicts

    return {
        "subnet": "172.31.240.0/24",
        "count": len(as_dicts()),
        "devices": as_dicts(),
    }


@app.get("/api/rules")
def list_rules() -> dict[str, Any]:
    return {"status": rules.status(), "rules": [rule.as_dict() for rule in rules.rules]}


@app.get("/api/detections")
def detections(
    limit: int = Query(100, ge=1, le=1000),
    severity: str | None = None,
    src: str | None = None,
    minutes: int = Query(1440, ge=1, le=43200),
) -> list[dict[str, Any]]:
    since = time.time() - minutes * 60
    return db.list_detections(
        settings.db_path, limit=_limit(limit, 1000), since_epoch=since, severity=severity, src_ip=src
    )


@app.get("/api/analysis")
def analysis(limit: int = Query(100, ge=1, le=500)) -> list[dict[str, Any]]:
    return db.list_analysis(settings.db_path, _limit(limit, 500))


@app.get("/api/llm")
def llm_status() -> dict[str, Any]:
    return analyzer.status() if analyzer else {"running": False, "enabled": False}


@app.get("/api/events")
def events(
    limit: int = Query(200, ge=1, le=5000),
    decoy: str | None = None,
    src: str | None = None,
    min_score: int = Query(0, ge=0, le=100),
) -> list[dict[str, Any]]:
    if src:
        rows = [
            event
            for event in db.list_events(settings.db_path, _limit(limit) * 5, decoy, min_score)
            if event["srcIp"] == src
        ][:_limit(limit)]
        return rows
    return db.list_events(settings.db_path, _limit(limit), decoy, min_score)


@app.get("/api/attackers")
def attackers(hours: int = Query(24, ge=1, le=720), limit: int = Query(200, ge=1, le=1000)):
    return db.list_attackers(settings.db_path, hours=hours, limit=limit)


@app.get("/api/iocs")
def iocs(limit: int = Query(500, ge=1, le=5000)) -> list[dict[str, Any]]:
    return db.list_iocs(settings.db_path, _limit(limit))


@app.get("/api/sessions")
def sessions(limit: int = Query(50, ge=1, le=500)) -> list[dict[str, Any]]:
    return db.list_sessions(settings.db_path, _limit(limit))


@app.get("/api/series")
def series(hours: int = Query(24, ge=1, le=168)) -> list[dict[str, Any]]:
    return db.hourly_series(settings.db_path, hours=hours)


@app.get("/api/health/decoys")
def decoy_health() -> list[dict[str, Any]]:
    now = time.time()
    last_minute = db.count_by_decoy(settings.db_path, now - 60)
    payload: list[dict[str, Any]] = []

    for relative, decoy in LOG_FILES:
        path = settings.log_dir / relative
        device = by_decoy(decoy)
        exists = path.exists()
        try:
            lag = max(0, int(now - path.stat().st_mtime)) if exists else -1
        except OSError:
            lag = -1

        payload.append(
            {
                "id": decoy,
                "status": "healthy" if exists else "degraded",
                "hostname": device.hostname if device else decoy,
                "deviceClass": device.device_class if device else "unknown",
                "vendor": device.vendor if device else "unknown",
                "model": device.model if device else "unknown",
                "mac": device.mac if device else "",
                "ip": device.ip if device else "",
                "uptimePct": 100.0 if exists else 0.0,
                "eventsPerMin": last_minute.get(decoy, 0),
                "logLagS": lag,
                "cpuPct": 0,
                "memMb": 0,
                "version": device.firmware if device else "-",
                "logPath": str(path),
            }
        )
    return payload


@app.get("/api/health/pipeline")
def pipeline() -> list[dict[str, Any]]:
    now = time.time()
    recent = db.count_events(settings.db_path, now - 300)
    flagged = db.count_detections(settings.db_path, now - 300)
    llm_state = analyzer.status() if analyzer else {"running": False, "enabled": False}
    return [
        {
            "name": "Decoy logs",
            "state": "ok" if any((settings.log_dir / rel).exists() for rel, _ in LOG_FILES) else "warn",
            "detail": f"{sum(1 for rel, _ in LOG_FILES if (settings.log_dir / rel).exists())}/{len(LOG_FILES)} log files present",
        },
        {
            "name": "Collector",
            "state": "ok" if collector else "warn",
            "detail": f"{recent} events / 5 min",
        },
        {"name": "SQLite (WAL)", "state": "ok", "detail": "ingest + read concurrently"},
        {"name": "Normalisation / scoring", "state": "ok", "detail": "per-decoy parsers, 0-99 score"},
        {
            "name": "Rule engine",
            "state": "ok" if rules.rules else "warn",
            "detail": f"{len(rules.rules)} rules · {flagged} flags / 5 min",
        },
        {
            "name": "Local LLM (Ollama)",
            "state": "ok" if llm_state.get("running") else "warn",
            "detail": f"{llm_state.get('model', '-')} · {llm_state.get('analysed', 0)} sources triaged",
        },
        {"name": "EDR pull API", "state": "ok", "detail": "/api/edr/detections (read-only)"},
    ]


# =============================================================================
# EDR surface. Read-only, stable schema, no outbound calls.
# =============================================================================

@app.get("/api/edr")
def edr_index() -> dict[str, Any]:
    return {
        "schema": edr.SCHEMA,
        "docs": "docs/edr-api.md",
        "endpoints": [
            "GET /api/edr/detections?since=<epoch>&limit=200",
            "GET /api/edr/attackers?hours=24&limit=200",
            "GET /api/edr/iocs?limit=500",
            "GET /api/edr/health",
        ],
        "auth": "Authorization: Bearer <EDR_API_TOKEN>" if settings.edr_api_token else "open (lab VLAN only)",
    }


@app.get("/api/edr/detections", dependencies=EDR_AUTH)
def edr_detections(
    since: float = Query(0, ge=0, description="epoch seconds, exclusive cursor"),
    limit: int = Query(200, ge=1, le=1000),
) -> dict[str, Any]:
    return edr.detections(settings.db_path, since_epoch=since, limit=_limit(limit, settings.edr_max_limit))


@app.get("/api/edr/attackers", dependencies=EDR_AUTH)
def edr_attackers(
    hours: int = Query(24, ge=1, le=720), limit: int = Query(200, ge=1, le=1000)
) -> dict[str, Any]:
    return edr.attackers(settings.db_path, hours=hours, limit=_limit(limit, settings.edr_max_limit))


@app.get("/api/edr/iocs", dependencies=EDR_AUTH)
def edr_iocs(limit: int = Query(500, ge=1, le=5000)) -> dict[str, Any]:
    return edr.iocs(settings.db_path, _limit(limit, settings.edr_max_limit))


@app.get("/api/edr/health", dependencies=EDR_AUTH)
def edr_health() -> dict[str, Any]:
    return edr.health(
        settings.db_path,
        collector.status() if collector else None,
        analyzer.status() if analyzer else None,
        rules.status(),
        auth_enabled=bool(settings.edr_api_token),
    )


@app.websocket("/ws/events")
async def ws_events(websocket: WebSocket) -> None:
    await websocket.accept()
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=500)
    broadcaster.subscribe(queue)
    try:
        # Prime the feed oldest-first: the client prepends, so newest ends on top.
        for event in reversed(db.list_events(settings.db_path, 25)):
            await websocket.send_json(event)
        while True:
            event = await queue.get()
            await websocket.send_json(event)
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        broadcaster.unsubscribe(queue)


@app.get("/api")
def api_index() -> JSONResponse:
    return JSONResponse(
        {
            "name": "IoT Honeypot API",
            "version": __version__,
            "endpoints": [
                "/api/health",
                "/api/health/decoys",
                "/api/health/pipeline",
                "/api/devices",
                "/api/rules",
                "/api/detections",
                "/api/analysis",
                "/api/llm",
                "/api/events",
                "/api/attackers",
                "/api/iocs",
                "/api/sessions",
                "/api/series",
                "/api/edr/detections",
                "/api/edr/attackers",
                "/api/edr/iocs",
                "/api/edr/health",
                "/ws/events",
            ],
        }
    )


# Mounted last: /api and /ws are matched first, everything else is the SPA.
if settings.static_dir and Path(settings.static_dir, "index.html").exists():
    app.mount("/", StaticFiles(directory=str(settings.static_dir), html=True), name="dashboard")
else:
    log.info("no dashboard build at %s; serving API only", settings.static_dir)
