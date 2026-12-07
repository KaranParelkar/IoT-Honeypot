"""Ollama-backed triage thread.

Runs beside the collector inside the API process. Every `LLM_INTERVAL_S` it
picks the source addresses with the highest-scoring new activity and asks the
local model for a verdict, a short summary and a recommended action. Results
land in the `analysis` table and are merged into `/api/detections` and the EDR
feed.

Failure is expected and handled: no Ollama, no model, bad JSON - the rules keep
flagging and the feed reports `analysis: null`.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any

from .db import Store, connect
from .llm import OllamaClient, OllamaError

log = logging.getLogger(__name__)


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class Analyzer:
    def __init__(
        self,
        store: Store,
        client: OllamaClient,
        interval_s: float = 60.0,
        min_score: int = 40,
        window_min: int = 60,
        max_ips: int = 4,
        warmup_s: float = 20.0,
    ) -> None:
        self.store = store
        self.client = client
        self.interval_s = max(15.0, interval_s)
        self.min_score = min_score
        self.window_min = window_min
        self.max_ips = max_ips
        self.warmup_s = warmup_s

        self.started_at = time.time()
        self.last_run_epoch: float | None = None
        self.analysed = 0
        self.errors = 0
        self.last_error: str | None = None
        self.running = False
        self._backoff_until = 0.0

    # -- thread -------------------------------------------------------------
    def run(self, stop: threading.Event) -> None:
        self.running = True
        log.info(
            "analyzer started: model=%s interval=%.0fs min_score=%d",
            self.client.model,
            self.interval_s,
            self.min_score,
        )
        if stop.wait(self.warmup_s):
            self.running = False
            return
        while not stop.is_set():
            try:
                self.tick()
            except Exception as exc:  # never let a bad batch kill the thread
                self.errors += 1
                self.last_error = str(exc)[:300]
                log.warning("analyzer tick failed: %s", exc, exc_info=True)
            stop.wait(self.interval_s)
        self.running = False

    # -- one batch ----------------------------------------------------------
    def tick(self) -> int:
        if not self.client.enabled or time.time() < self._backoff_until:
            return 0

        since = time.time() - self.window_min * 60
        candidates = self.store.pending_analysis_ips(self.min_score, since, self.max_ips)
        if not candidates:
            return 0

        analysed = 0
        for candidate in candidates:
            ip = str(candidate["srcIp"])
            events = self.store.events_for_source(ip, since, limit=40)
            if not events:
                continue
            try:
                verdict = self.client.classify(ip, events)
            except OllamaError as exc:
                self.errors += 1
                self.last_error = str(exc)[:300]
                # Back off: a dead Ollama should not be hammered every minute.
                self._backoff_until = time.time() + min(900.0, self.interval_s * (2 ** min(self.errors, 4)))
                log.warning("llm unavailable (%s); backing off", exc)
                break

            record = {
                "src_ip": ip,
                "created_epoch": time.time(),
                "created_ts": _iso(time.time()),
                "status": "ok",
                "verdict": verdict["verdict"],
                "confidence": verdict["confidence"],
                "summary": verdict["summary"],
                "activity": verdict["activity"],
                "tags": verdict["tags"],
                "mitre": verdict["mitre"],
                "action": verdict["action"],
                "model": verdict["model"],
                "event_count": int(candidate["events"]),
                "last_event_epoch": float(candidate["lastEpoch"]),
                "max_score": int(candidate["maxScore"]),
            }
            self.store.save_analysis(record)
            self.analysed += 1
            analysed += 1
            log.info(
                "llm verdict %s (%d%%) for %s: %s",
                verdict["verdict"],
                verdict["confidence"],
                ip,
                verdict["activity"] or verdict["summary"][:80],
            )

        self.last_run_epoch = time.time()
        return analysed

    # -- introspection ------------------------------------------------------
    def status(self) -> dict[str, Any]:
        analysed_ips = 0
        try:
            conn = connect(self.store.path)
            try:
                row = conn.execute("SELECT COUNT(*) AS n FROM analysis").fetchone()
                analysed_ips = int(row["n"]) if row else 0
            finally:
                conn.close()
        except Exception:  # noqa: BLE001 - status must never raise
            analysed_ips = 0

        return {
            "running": self.running,
            "enabled": self.client.enabled,
            "model": self.client.model,
            "intervalS": self.interval_s,
            "windowMin": self.window_min,
            "minScore": self.min_score,
            "analysed": self.analysed,
            "analysedSources": analysed_ips,
            "errors": self.errors,
            "lastRun": _iso(self.last_run_epoch) if self.last_run_epoch else None,
            "lastError": self.last_error,
            "backoffUntil": _iso(self._backoff_until) if self._backoff_until > time.time() else None,
            "client": self.client.status(),
        }
