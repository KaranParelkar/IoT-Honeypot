"""Detection rule engine.

Rules live in `backend/rules/detections.yml` - they are data, not code, so a
SOC can tune the deployment without shipping a new image. Every rule is a set
of field matches plus an optional threshold (N matches inside a window), which
covers both single-event detections (a Modbus write) and behavioural ones
(eight failed logins in two minutes).

The engine is deliberately small and deterministic:

* no regex compilation per event (patterns are compiled once at load),
* no I/O and no LLM in the hot path,
* a malformed rule is warned about and skipped, never fatal.

The analyzer thread consumes the detections this engine writes.
"""

from __future__ import annotations

import fnmatch
import hashlib
import logging
import re
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .parsers import Event

log = logging.getLogger(__name__)

REGEX_KEYS = ("message_regex", "command_regex", "username_regex", "password_regex")
SCALAR_KEYS = ("event_type", "decoy", "service", "proto", "severity")
INT_KEYS = ("dst_port", "min_score", "max_score")
MATCH_KEYS = set(SCALAR_KEYS) | set(INT_KEYS) | set(REGEX_KEYS)

MIN_SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _value_matches(expected: Any, actual: str) -> bool:
    """Case-insensitive match supporting `*`/`?` globs anywhere in the pattern.

    `login.*`, `*.login_attempt` and `*.login_*` all work; a pattern without a
    wildcard is a plain equality test. (Only a trailing `*` used to work, which
    silently disabled every rule written as `*.login_attempt`.)
    """
    actual_l = (actual or "").lower()
    for candidate in _as_list(expected):
        pattern = str(candidate).lower()
        if any(ch in pattern for ch in "*?") and fnmatch.fnmatchcase(actual_l, pattern):
            return True
        if actual_l == pattern:
            return True
    return False


@dataclass(slots=True)
class Match:
    """AND of every populated field; `any_of` is an OR over nested matches."""

    event_type: Any = None
    decoy: Any = None
    service: Any = None
    proto: Any = None
    severity: Any = None
    dst_port: Any = None
    min_score: int | None = None
    max_score: int | None = None
    message_regex: re.Pattern[str] | None = None
    command_regex: re.Pattern[str] | None = None
    username_regex: re.Pattern[str] | None = None
    password_regex: re.Pattern[str] | None = None
    any_of: tuple["Match", ...] = ()

    def matches(self, evt: Event) -> bool:
        if self.decoy is not None and not _value_matches(self.decoy, evt.decoy):
            return False
        if self.service is not None and not _value_matches(self.service, evt.service):
            return False
        if self.proto is not None and not _value_matches(self.proto, evt.proto):
            return False
        if self.event_type is not None and not _value_matches(self.event_type, evt.event_type):
            return False
        if self.severity is not None and not _value_matches(self.severity, evt.severity):
            return False
        if self.dst_port is not None:
            ports = {int(p) for p in _as_list(self.dst_port)}
            if evt.dst_port not in ports:
                return False
        if self.min_score is not None and evt.score < self.min_score:
            return False
        if self.max_score is not None and evt.score > self.max_score:
            return False
        for pattern, text in (
            (self.message_regex, evt.message),
            (self.command_regex, evt.command or ""),
            (self.username_regex, evt.username or ""),
            (self.password_regex, evt.password or ""),
        ):
            if pattern is not None and not pattern.search(text):
                return False
        if self.any_of and not any(child.matches(evt) for child in self.any_of):
            return False
        return True


@dataclass(slots=True)
class Threshold:
    count: int
    window_s: int
    group_by: str = "src_ip"


@dataclass(slots=True)
class Rule:
    id: str
    name: str
    description: str
    severity: str
    score: int
    tags: tuple[str, ...]
    mitre: tuple[str, ...]
    response: tuple[str, ...]
    match: Match
    decoys: tuple[str, ...] = ()
    threshold: Threshold | None = None
    enabled: bool = True
    hits: int = 0

    def applies_to(self, evt: Event) -> bool:
        if not self.enabled:
            return False
        if self.decoys and evt.decoy not in self.decoys:
            return False
        return self.match.matches(evt)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "severity": self.severity,
            "score": self.score,
            "tags": list(self.tags),
            "mitre": list(self.mitre),
            "response": list(self.response),
            "decoys": list(self.decoys),
            "threshold": (
                {"count": self.threshold.count, "windowS": self.threshold.window_s, "groupBy": self.threshold.group_by}
                if self.threshold
                else None
            ),
            "enabled": self.enabled,
            "hits": self.hits,
        }


def _build_match(raw: Any, rule_id: str = "") -> Match | None:
    if raw is None:
        return Match()
    if not isinstance(raw, dict):
        log.warning("rule %s: 'match' must be a mapping", rule_id)
        return None

    unknown = set(raw) - MATCH_KEYS - {"any_of"}
    if unknown:
        log.warning("rule %s: ignoring unknown match keys %s", rule_id, sorted(unknown))

    def compile_one(key: str) -> re.Pattern[str] | None:
        value = raw.get(key)
        if value is None:
            return None
        try:
            return re.compile(str(value), re.IGNORECASE)
        except re.error as exc:
            raise ValueError(f"{key}: {exc}") from exc

    try:
        return Match(
            event_type=raw.get("event_type"),
            decoy=raw.get("decoy"),
            service=raw.get("service"),
            proto=raw.get("proto"),
            severity=raw.get("severity"),
            dst_port=raw.get("dst_port"),
            min_score=int(raw["min_score"]) if raw.get("min_score") is not None else None,
            max_score=int(raw["max_score"]) if raw.get("max_score") is not None else None,
            message_regex=compile_one("message_regex"),
            command_regex=compile_one("command_regex"),
            username_regex=compile_one("username_regex"),
            password_regex=compile_one("password_regex"),
            any_of=tuple(
                child
                for child in (_build_match(item, rule_id) for item in _as_list(raw.get("any_of")))
                if child is not None
            ),
        )
    except (ValueError, TypeError) as exc:
        log.warning("rule %s: bad match (%s)", rule_id, exc)
        return None


class RuleEngine:
    """Loads YAML once and evaluates each normalized event against it."""

    def __init__(self, rules: Iterable[Rule] = (), source: str = "(none)") -> None:
        self.rules: list[Rule] = list(rules)
        self.source = source
        self.loaded_at = datetime.now(tz=timezone.utc).timestamp()
        self.error: str | None = None
        self.evaluated = 0
        # rule id -> group key -> deque of match epochs
        self._windows: dict[str, dict[str, deque[float]]] = {}
        # hot reload bookkeeping: source mtime + last stat time (monotonic)
        self._mtime: float | None = self._source_mtime()
        self._last_stat = 0.0
        self.reloads = 0

    # -- loading ------------------------------------------------------------
    @classmethod
    def load(cls, path: Path) -> "RuleEngine":
        try:
            import yaml  # imported lazily so the API still boots without rules
        except ImportError:  # pragma: no cover - dependency is pinned
            engine = cls((), str(path))
            engine.error = "PyYAML is not installed"
            log.error("rule engine disabled: PyYAML missing")
            return engine

        try:
            document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except (OSError, yaml.YAMLError) as exc:
            engine = cls((), str(path))
            engine.error = f"cannot read rules: {exc}"
            log.error("rule engine disabled: %s", exc)
            return engine

        parsed: list[Rule] = []
        seen: set[str] = set()
        for index, raw in enumerate(document.get("rules") or []):
            if not isinstance(raw, dict):
                log.warning("rule #%d is not a mapping, skipped", index)
                continue
            rule = _build_rule(raw)
            if rule is None:
                continue
            if rule.id in seen:
                log.warning("duplicate rule id %s, skipped", rule.id)
                continue
            seen.add(rule.id)
            parsed.append(rule)

        engine = cls(parsed, str(path))
        log.info("rule engine loaded %d rules from %s", len(parsed), path)
        return engine

    # -- hot reload ---------------------------------------------------------
    def _source_mtime(self) -> float | None:
        try:
            return Path(self.source).stat().st_mtime
        except OSError:
            return None

    def maybe_reload(self, min_interval_s: float = 3.0) -> bool:
        """Pick up edits to the YAML without restarting the API.

        Bounded cost: at most one stat() every `min_interval_s`. A broken edit
        keeps the last known-good rules in place (the engine never goes dark
        because someone saved a half-written file).
        """
        now = time.monotonic()
        if now - self._last_stat < min_interval_s:
            return False
        self._last_stat = now
        mtime = self._source_mtime()
        if mtime is None or mtime == self._mtime:
            return False
        fresh = RuleEngine.load(Path(self.source))
        if fresh.error:
            log.warning("rules reload skipped, keeping previous set: %s", fresh.error)
            self._mtime = mtime
            return False
        self.rules = fresh.rules
        self._windows.clear()
        self._mtime = mtime
        self.reloads += 1
        log.info("rules hot-reloaded: %d rules", len(self.rules))
        return True

    # -- evaluation ---------------------------------------------------------
    def evaluate(self, evt: Event, event_id: str) -> list[dict[str, Any]]:
        self.maybe_reload()
        self.evaluated += 1
        detections: list[dict[str, Any]] = []
        epoch = evt.ts.timestamp()

        for rule in self.rules:
            if not rule.applies_to(evt):
                continue

            occurrences = 1
            if rule.threshold is not None:
                crossed, occurrences = self._threshold_crossed(rule, evt, epoch)
                if not crossed:
                    continue

            rule.hits += 1
            detections.append(self._detection(rule, evt, event_id, epoch, occurrences=occurrences))
        return detections

    def _threshold_crossed(self, rule: Rule, evt: Event, epoch: float) -> tuple[bool, int]:
        """True exactly when the window reaches the configured count."""
        assert rule.threshold is not None
        group = getattr(evt, rule.threshold.group_by, "") or ""
        windows = self._windows.setdefault(rule.id, {})
        bucket = windows.setdefault(str(group), deque())
        cutoff = epoch - rule.threshold.window_s
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        bucket.append(epoch)
        total = len(bucket)
        # Fire on the crossing and then once per additional `count` events, so a
        # long flood cannot generate one alert per packet.
        crossed = total >= rule.threshold.count and total % rule.threshold.count == 0
        return crossed, total

    def _detection(
        self, rule: Rule, evt: Event, event_id: str, epoch: float, occurrences: int = 1
    ) -> dict[str, Any]:
        evidence: dict[str, Any] = {"eventType": evt.event_type, "message": evt.message[:500]}
        if evt.command:
            evidence["command"] = evt.command[:500]
        if evt.username:
            evidence["username"] = evt.username
        if evt.password:
            evidence["password"] = evt.password
        digest = hashlib.sha1(
            f"{rule.id}|{event_id}|{occurrences}".encode("utf-8", "replace")
        ).hexdigest()[:32]
        return {
            "id": digest,
            "ruleId": rule.id,
            "ruleName": rule.name,
            "description": rule.description,
            "severity": rule.severity,
            "score": max(evt.score, rule.score),
            "ts": _iso(epoch),
            "tsEpoch": epoch,
            "srcIp": evt.src_ip,
            "decoy": evt.decoy,
            "service": evt.service,
            "eventType": evt.event_type,
            "message": evt.message[:500],
            "evidence": evidence,
            "tags": list(rule.tags),
            "mitre": list(rule.mitre),
            "response": list(rule.response),
            "eventId": event_id,
            "occurrences": occurrences,
        }

    # -- introspection ------------------------------------------------------
    def reset_state(self) -> None:
        self._windows.clear()
        for rule in self.rules:
            rule.hits = 0

    def status(self) -> dict[str, Any]:
        by_severity: dict[str, int] = {}
        for rule in self.rules:
            by_severity[rule.severity] = by_severity.get(rule.severity, 0) + 1
        return {
            "source": self.source,
            "rules": len(self.rules),
            "enabled": sum(1 for r in self.rules if r.enabled),
            "bySeverity": by_severity,
            "evaluated": self.evaluated,
            "hits": sum(r.hits for r in self.rules),
            "error": self.error,
            "reloads": self.reloads,
        }


def _build_rule(raw: dict[str, Any]) -> Rule | None:
    rule_id = str(raw.get("id") or "").strip()
    if not rule_id:
        log.warning("rule without an id skipped")
        return None
    name = str(raw.get("name") or rule_id)
    match = _build_match(raw.get("match"), rule_id)
    if match is None:
        return None

    severity = str(raw.get("severity") or "medium").lower()
    if severity not in MIN_SEVERITY_ORDER:
        log.warning("rule %s: unknown severity %r, using medium", rule_id, severity)
        severity = "medium"

    threshold: Threshold | None = None
    raw_threshold = raw.get("threshold")
    if isinstance(raw_threshold, dict):
        try:
            count = max(2, int(raw_threshold.get("count", 5)))
            window_s = max(10, int(raw_threshold.get("window_s", 60)))
            group_by = str(raw_threshold.get("group_by", "src_ip"))
            if group_by not in {"src_ip", "decoy", "username"}:
                raise ValueError(f"unsupported group_by {group_by!r}")
            threshold = Threshold(count=count, window_s=window_s, group_by=group_by)
        except (TypeError, ValueError) as exc:
            log.warning("rule %s: bad threshold (%s), rule disabled", rule_id, exc)
            return None

    try:
        score = int(raw.get("score", {"low": 20, "medium": 45, "high": 75, "critical": 95}[severity]))
    except (TypeError, ValueError):
        score = {"low": 20, "medium": 45, "high": 75, "critical": 95}[severity]

    return Rule(
        id=rule_id,
        name=name,
        description=str(raw.get("description") or ""),
        severity=severity,
        score=max(0, min(99, score)),
        tags=tuple(str(t) for t in _as_list(raw.get("tags"))),
        mitre=tuple(str(t) for t in _as_list(raw.get("mitre"))),
        response=tuple(str(t) for t in _as_list(raw.get("response"))),
        match=match,
        decoys=tuple(str(d) for d in _as_list(raw.get("decoys"))),
        threshold=threshold,
        enabled=bool(raw.get("enabled", True)),
    )


def default_rules_path() -> Path:
    """backend/rules/detections.yml both locally and inside the image."""
    here = Path(__file__).resolve()
    for candidate in (
        here.parent.parent / "rules" / "detections.yml",  # backend/app -> backend/rules
        here.parent / "rules" / "detections.yml",
        Path("/app/rules/detections.yml"),
    ):
        if candidate.exists():
            return candidate
    return here.parent.parent / "rules" / "detections.yml"
