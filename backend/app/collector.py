"""Decoy log tailers.

One thread polls each decoy log, parses new lines and writes them to SQLite.
Offsets are persisted so a restart resumes where it stopped; every event also
carries a content hash, so even a full re-read cannot duplicate rows.

Rotation is handled by inode/size: Cowrie and OpenCanary reopen their log on
restart, and the tailer must follow the new file instead of the deleted one.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from .broadcast import Broadcaster
from .config import settings
from .db import Store, init_db
from .parsers import LOG_FILES, PARSERS
from .rules import RuleEngine

log = logging.getLogger(__name__)

MAX_READ_BYTES = 1 << 20  # 1 MiB per file per poll: catches up quickly, bounded memory
PRUNE_EVERY_S = 3600


@dataclass
class Tailer:
    decoy: str
    path: Path
    store: Store
    broadcaster: Broadcaster
    rules: RuleEngine = field(default_factory=RuleEngine)
    offset: int = 0
    inode: str = ""
    buffer: str = ""
    exists: bool = False
    last_read: float = 0.0
    total: int = 0
    _primed: bool = field(default=False, repr=False)

    @property
    def key(self) -> str:
        return f"{self.decoy}/{self.path.name}"

    def prime(self) -> None:
        saved_inode, saved_offset = self.store.get_offset(self.key)
        try:
            stat = self.path.stat()
        except OSError:
            self.inode, self.offset = saved_inode, saved_offset
            return
        current_inode = _inode(stat)
        if current_inode == saved_inode:
            self.inode, self.offset = current_inode, saved_offset
        else:
            # Different file than last run: either a fresh install or a rotation
            # while we were down. Start at the beginning; hashes dedupe the rest.
            self.inode, self.offset = current_inode, 0
        self._primed = True

    def poll(self) -> int:
        if not self._primed:
            self.prime()

        try:
            stat = self.path.stat()
        except OSError:
            self.exists = False
            return 0

        self.exists = True
        current_inode = _inode(stat)

        if current_inode != self.inode:
            log.info("log rotated or replaced: %s (offset reset)", self.path)
            self.offset, self.buffer = 0, ""
            self.inode = current_inode
        if stat.st_size < self.offset:
            # Truncated in place (copytruncate rotation).
            self.offset, self.buffer = 0, ""

        if stat.st_size <= self.offset:
            return 0

        try:
            with self.path.open("rb") as handle:
                handle.seek(self.offset)
                chunk = handle.read(MAX_READ_BYTES)
        except OSError as exc:
            log.warning("cannot read %s: %s", self.path, exc)
            return 0

        if not chunk:
            return 0

        self.offset += len(chunk)
        text = self.buffer + chunk.decode("utf-8", "replace")
        lines = text.split("\n")
        # The last element is either "" (clean EOF) or a half-written line.
        self.buffer = lines.pop()

        parser = PARSERS[self.decoy]
        inserted = 0
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                event = parser(line)
            except Exception:  # a malformed line must never stop the collector
                log.debug("parser error in %s", self.path, exc_info=True)
                continue
            if event is None:
                continue
            published = self.store.insert_event(event)
            if published is not None:
                self.broadcaster.publish(published)
                inserted += 1
                # Rules run on the ingest path: a detection exists the moment
                # the event does, so the dashboard and EDR feed never lag.
                try:
                    for detection in self.rules.evaluate(event, published["id"]):
                        self.store.insert_detection(detection)
                except Exception:  # a broken rule must never stop ingest
                    log.warning("rule evaluation failed for %s", event.decoy, exc_info=True)

        self.store.set_offset(self.key, self.inode, self.offset)
        self.last_read = time.time()
        self.total += inserted
        return inserted


def _inode(stat: os.stat_result) -> str:
    return f"{stat.st_dev}:{stat.st_ino}"


class Collector:
    def __init__(self, store: Store, broadcaster: Broadcaster, rules: RuleEngine | None = None) -> None:
        self.store = store
        self.broadcaster = broadcaster
        self.rules = rules or RuleEngine()
        self.tailers = [
            Tailer(
                decoy=decoy,
                path=settings.log_dir / rel,
                store=store,
                broadcaster=broadcaster,
                rules=self.rules,
            )
            for rel, decoy in LOG_FILES
        ]
        self.started_at = time.time()
        self.last_poll = 0.0
        self.cycles = 0
        self.error: str | None = None
        self.rules_error: str | None = None

    def run(self, stop: threading.Event) -> None:
        init_db(settings.db_path)
        # Prime against the persisted offsets before the first cycle.
        for tailer in self.tailers:
            tailer.prime()
        log.info(
            "collector started: db=%s logs=%s files=%d",
            settings.db_path,
            settings.log_dir,
            len(self.tailers),
        )

        last_prune = 0.0
        while not stop.is_set():
            for tailer in self.tailers:
                try:
                    tailer.poll()
                except Exception as exc:  # keep the other decoys ingesting
                    self.error = f"{tailer.decoy}: {exc}"
                    log.warning("tailer %s failed: %s", tailer.decoy, exc, exc_info=True)
            self.last_poll = time.time()
            self.cycles += 1

            if settings.retention_days > 0 and self.last_poll - last_prune > PRUNE_EVERY_S:
                last_prune = self.last_poll
                try:
                    removed = self.store.prune(settings.retention_days)
                    if removed:
                        log.info("retention: removed %d events", removed)
                except Exception:
                    log.warning("retention prune failed", exc_info=True)

            stop.wait(settings.poll_interval_s)

        self.store.close()
        log.info("collector stopped after %.0fs", time.time() - self.started_at)

    def status(self) -> dict[str, object]:
        return {
            "running": True,
            "cycles": self.cycles,
            "lastPollAgoS": round(time.time() - self.last_poll) if self.last_poll else None,
            "uptimeS": round(time.time() - self.started_at),
            "subscribers": self.broadcaster.subscribers,
            "error": self.error,
            "rules": self.rules.status(),
            "files": [
                {
                    "decoy": t.decoy,
                    "path": str(t.path),
                    "exists": t.exists,
                    "offset": t.offset,
                    "eventsIngested": t.total,
                }
                for t in self.tailers
            ],
        }
