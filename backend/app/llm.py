"""Local Ollama client for triage of suspicious activity.

Small on purpose: stdlib HTTP, one strict-JSON contract, hard timeout. The
model never gets raw log files, only the normalized events for one source
address, so prompt size stays bounded and nothing leaves the lab.

If Ollama is down (or disabled) the caller keeps working: rules still fire and
the EDR feed simply reports `analysis: null` for that source.
"""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.request
from typing import Any

log = logging.getLogger(__name__)

SYSTEM_PROMPT = (
    "You are a SOC analyst triaging an isolated IoT/OT honeypot. "
    "You receive normalized events captured from one source address. "
    "Reply with strict JSON only, no prose, using exactly these keys: "
    '{"verdict":"malicious|suspicious|benign",'
    '"confidence":0-100,'
    '"summary":"one or two sentences, max 240 chars",'
    '"activity":"short label, e.g. camera credential brute force",'
    '"tags":["lowercase","labels"],'
    '"mitre":["Txxxx"],'
    '"recommended_action":"one concrete next step"}'
)


class OllamaError(RuntimeError):
    """Any failure talking to Ollama (connection, timeout, bad JSON)."""


class OllamaClient:
    def __init__(self, base_url: str, model: str, timeout_s: float = 20.0, enabled: bool = True) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout_s = timeout_s
        self.enabled = enabled
        self.last_error: str | None = None
        self.last_latency_s: float | None = None
        self.calls = 0
        self.failures = 0

    # -- transport ----------------------------------------------------------
    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            f"{self.base_url}{path}",
            data=body,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_s) as response:
                return json.loads(response.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:300].decode("utf-8", "replace")
            raise OllamaError(f"HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise OllamaError(f"unreachable: {exc}") from exc
        except json.JSONDecodeError as exc:
            raise OllamaError(f"non-JSON response: {exc}") from exc

    def available(self) -> tuple[bool, str]:
        if not self.enabled:
            return False, "disabled by LLM_ENABLED=false"
        try:
            with urllib.request.urlopen(f"{self.base_url}/api/tags", timeout=min(5.0, self.timeout_s)) as response:
                payload = json.loads(response.read().decode("utf-8", "replace"))
            models = [str(m.get("name", "")) for m in payload.get("models", [])]
            if models and not any(m.split(":")[0] == self.model.split(":")[0] for m in models):
                return False, f"model {self.model} not pulled (have: {', '.join(models[:4]) or 'none'})"
            return True, "ok"
        except Exception as exc:  # noqa: BLE001 - availability probe must never raise
            return False, str(exc)[:200]

    # -- inference ----------------------------------------------------------
    def classify(self, ip: str, events: list[dict[str, Any]]) -> dict[str, Any]:
        """One JSON verdict for one source IP. Raises OllamaError on failure."""
        if not self.enabled:
            raise OllamaError("LLM disabled")
        if not events:
            raise OllamaError("no events to analyse")

        lines = [
            (
                f"{e.get('ts','')} decoy={e.get('decoy','')} svc={e.get('service','')} "
                f"type={e.get('type','')} score={e.get('score','')} :: {str(e.get('message',''))[:200]}"
            )
            for e in events[-30:]
        ]
        prompt = (
            f"Source address: {ip}\n"
            f"Events ({len(lines)} shown, newest last):\n" + "\n".join(lines) + "\n\n"
            "Decide whether this source is malicious, suspicious or benign for an IoT honeypot."
        )

        started = time.monotonic()
        payload = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "options": {"temperature": 0, "num_predict": 260, "num_ctx": 2048},
        }
        try:
            response = self._post("/api/chat", payload)
            self.calls += 1
            self.last_latency_s = round(time.monotonic() - started, 2)
            content = (response.get("message") or {}).get("content") or ""
            verdict = json.loads(content)
        except OllamaError as exc:
            self.failures += 1
            self.last_error = str(exc)[:300]
            raise
        except (json.JSONDecodeError, AttributeError, TypeError) as exc:
            self.failures += 1
            self.last_error = f"model returned invalid JSON: {exc}"[:300]
            raise OllamaError(self.last_error) from exc

        self.last_error = None
        return _normalize(verdict, self.model)

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "baseUrl": self.base_url,
            "model": self.model,
            "calls": self.calls,
            "failures": self.failures,
            "lastError": self.last_error,
            "lastLatencyS": self.last_latency_s,
        }


def _str_list(value: Any, limit: int = 8) -> list[str]:
    if isinstance(value, str):
        value = [v.strip() for v in value.split(",")]
    if not isinstance(value, list):
        return []
    return [str(v)[:40] for v in value if str(v).strip()][:limit]


def _normalize(raw: Any, model: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise OllamaError("verdict is not a JSON object")

    verdict = str(raw.get("verdict", "unknown")).lower().strip()
    if verdict not in {"malicious", "suspicious", "benign"}:
        # Models sometimes answer "malicious behaviour"; keep the first word.
        verdict = next(
            (v for v in ("malicious", "suspicious", "benign") if v in verdict), "suspicious"
        )

    try:
        confidence = int(float(raw.get("confidence", 50)))
    except (TypeError, ValueError):
        confidence = 50

    return {
        "model": model,
        "verdict": verdict,
        "confidence": max(0, min(100, confidence)),
        "summary": str(raw.get("summary") or "")[:400],
        "activity": str(raw.get("activity") or "")[:120],
        "tags": _str_list(raw.get("tags")),
        "mitre": _str_list(raw.get("mitre"), limit=6),
        "action": str(raw.get("recommended_action") or raw.get("action") or "")[:240],
    }
