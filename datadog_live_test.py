#!/usr/bin/env python3
"""
Hermes live Datadog scrubber test.

The main harness (entrypoint.py) proves that Hermes's own scrubbers catch the
16 HIPAA Safe Harbor canaries. This script proves something different: that
the customer's *own* Datadog account redacts them. It

  1. sends the 16 synthetic canary logs to the Datadog log intake, tagged with
     a unique run id,
  2. polls Datadog Logs Search until they are indexed (or a timeout passes),
  3. classifies every canary as `redacted` (arrived, no canary value left),
     `leaked` (a canary value is still visible somewhere in the stored event)
     or `not_found` (never showed up in search),
  4. writes an Ed25519-signed receipt, and
  5. optionally reports the result back to Datadog as an event and as
     `hermes.canary.*` gauge metrics, which feed the dashboard and monitor in
     ./datadog/.

All canary values are synthetic; no real PHI is generated or sent.

Environment
-----------
  DD_API_KEY                  Datadog API key (required)
  DD_APP_KEY                  Datadog application key with logs_read_data (required)
  DD_SITE                     Datadog site, e.g. datadoghq.com, datadoghq.eu (default datadoghq.com)
  DD_SERVICE                  service attached to the canary logs (default hermes-canary)
  HERMES_ED25519_PRIVATE_KEY  64 hex chars, the Ed25519 private seed (required)
  HERMES_DD_WAIT_SECONDS      how long to wait for indexing (default 120)
  HERMES_DD_POLL_SECONDS      seconds between searches (default 10)
  HERMES_DD_REPORT            'true' to send the event and metrics back (default true)
  FAIL_ON_LEAK                'true' to exit 1 when a canary leaks (default false)
  FAIL_ON_INCONCLUSIVE        'true' to exit 1 when canaries are missing (default false)
  OUTPUT_DIR                  receipt directory (default ./hermes-evidence)
  RULESET                     ruleset id (default hipaa-safe-harbor-16)

Usage
-----
  python datadog_live_test.py                # run the live test
  python datadog_live_test.py --generate-key # print a new Ed25519 key pair
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from entrypoint import CanaryVector, _load_ruleset  # noqa: E402

RECEIPT_SCHEMA_VERSION = "datadog-live-1.0"
SIGNATURE_ALG = "ed25519"

SUPPORTED_SITES = {
    "datadoghq.com",
    "us3.datadoghq.com",
    "us5.datadoghq.com",
    "datadoghq.eu",
    "ap1.datadoghq.com",
    "ap2.datadoghq.com",
    "ddog-gov.com",
}

OUTCOME_REDACTED = "redacted"
OUTCOME_LEAKED = "leaked"
OUTCOME_NOT_FOUND = "not_found"

STATUS_PASSED = "PASSED"
STATUS_FAILED = "FAILED"
STATUS_INCONCLUSIVE = "INCONCLUSIVE"

HTTP_TIMEOUT = 20
RETRY_STATUSES = {429, 500, 502, 503, 504}


class DatadogError(RuntimeError):
    """Raised when Datadog rejects a request in a way the run cannot recover from."""


# ---------------------------------------------------------------------------
# Datadog client
# ---------------------------------------------------------------------------


@dataclass
class DatadogClient:
    api_key: str
    app_key: str
    site: str = "datadoghq.com"
    session: Any = field(default_factory=requests.Session)
    retries: int = 3
    backoff_seconds: float = 2.0

    def __post_init__(self) -> None:
        if self.site not in SUPPORTED_SITES:
            raise ValueError(
                f"Unsupported Datadog site '{self.site}'. Supported: {', '.join(sorted(SUPPORTED_SITES))}"
            )
        if not self.api_key:
            raise ValueError("DD_API_KEY is required.")
        if not self.app_key:
            raise ValueError("DD_APP_KEY is required (needs the logs_read_data permission).")

    @property
    def intake_url(self) -> str:
        return f"https://http-intake.logs.{self.site}/api/v2/logs"

    @property
    def api_base(self) -> str:
        return f"https://api.{self.site}"

    def _post(self, url: str, body: Any, *, with_app_key: bool, what: str) -> requests.Response:
        headers = {"Content-Type": "application/json", "DD-API-KEY": self.api_key}
        if with_app_key:
            headers["DD-APPLICATION-KEY"] = self.app_key
        last: Optional[requests.Response] = None
        for attempt in range(self.retries + 1):
            last = self.session.post(url, headers=headers, data=json.dumps(body), timeout=HTTP_TIMEOUT)
            if last.status_code not in RETRY_STATUSES:
                break
            if attempt < self.retries:
                time.sleep(self.backoff_seconds * (attempt + 1))
        assert last is not None
        if last.status_code in (401, 403):
            raise DatadogError(
                f"Datadog refused the {what} request (HTTP {last.status_code}). "
                "Check that the API key, application key and site match the same Datadog org."
            )
        if last.status_code >= 400:
            raise DatadogError(f"Datadog {what} request failed with HTTP {last.status_code}.")
        return last

    def send_logs(self, entries: List[Dict[str, Any]]) -> None:
        self._post(self.intake_url, entries, with_app_key=False, what="log intake")

    def search_logs(self, query: str, *, lookback: str = "now-30m", limit: int = 100) -> List[Dict[str, Any]]:
        body = {
            "filter": {"query": query, "from": lookback, "to": "now"},
            "page": {"limit": limit},
            "sort": "timestamp",
        }
        resp = self._post(f"{self.api_base}/api/v2/logs/events/search", body, with_app_key=True, what="logs search")
        return list(resp.json().get("data") or [])

    def send_event(self, title: str, text: str, alert_type: str, tags: List[str]) -> None:
        body = {"title": title, "text": text, "alert_type": alert_type, "tags": tags, "source_type_name": "hermes"}
        self._post(f"{self.api_base}/api/v1/events", body, with_app_key=False, what="event")

    def send_gauges(self, values: Dict[str, float], tags: List[str], timestamp: Optional[int] = None) -> None:
        ts = int(timestamp if timestamp is not None else time.time())
        series = [
            {"metric": name, "type": 3, "points": [{"timestamp": ts, "value": float(value)}], "tags": tags}
            for name, value in values.items()
        ]
        self._post(f"{self.api_base}/api/v2/series", {"series": series}, with_app_key=False, what="metrics")


# ---------------------------------------------------------------------------
# Canary logs and classification
# ---------------------------------------------------------------------------


def build_log_entries(vectors: List[CanaryVector], run_id: str, service: str) -> List[Dict[str, Any]]:
    """One log line per canary. Only the message carries the synthetic value."""
    return [
        {
            "ddsource": "hermes-canary",
            "ddtags": f"hermes:canary,hermes_run:{run_id}",
            "hostname": "hermes-canary-runner",
            "service": service,
            "message": vector.sample,
            "hermes": {"run_id": run_id, "category": vector.category},
        }
        for vector in vectors
    ]


def _event_category(event: Dict[str, Any]) -> Optional[str]:
    attrs = (event.get("attributes") or {}).get("attributes") or {}
    hermes = attrs.get("hermes") or {}
    category = hermes.get("category")
    return category if isinstance(category, str) else None


def _event_message(event: Dict[str, Any]) -> str:
    message = (event.get("attributes") or {}).get("message")
    return message if isinstance(message, str) else ""


def _searchable_text(event: Dict[str, Any]) -> str:
    """Everything the customer's log carried: message, custom attributes and tags.

    Datadog's own fields (event id, ingest timestamp) are left out so that a
    date canary can't match the day the test happens to run.
    """
    attributes = event.get("attributes") or {}
    parts = [
        _event_message(event),
        json.dumps(attributes.get("attributes") or {}, sort_keys=True, ensure_ascii=False),
        json.dumps(attributes.get("tags") or [], ensure_ascii=False),
    ]
    return "\n".join(parts)


def _needles(vector: CanaryVector) -> List[str]:
    return [n for n in vector.needle.split("|") if n]


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def classify(vectors: List[CanaryVector], events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Decide, for every canary, whether Datadog stored it redacted, leaked or not at all.

    A canary counts as leaked when any of its values appears anywhere in the
    stored event (message, attributes or tags), not only in the message.
    """
    by_category: Dict[str, List[Dict[str, Any]]] = {}
    for event in events:
        category = _event_category(event)
        if category:
            by_category.setdefault(category, []).append(event)

    results: List[Dict[str, Any]] = []
    for vector in vectors:
        matches = by_category.get(vector.category, [])
        row: Dict[str, Any] = {
            "category": vector.category,
            "safe_harbor_label": vector.safe_harbor_label,
            "sample_sha256": _sha256(vector.sample),
        }
        if not matches:
            row["outcome"] = OUTCOME_NOT_FOUND
        else:
            serialized = [_searchable_text(m) for m in matches]
            leaked = any(needle in blob for blob in serialized for needle in _needles(vector))
            observed = _event_message(matches[0])
            row["outcome"] = OUTCOME_LEAKED if leaked else OUTCOME_REDACTED
            row["observed_sha256"] = _sha256(observed)
            if not leaked:
                # Safe to keep: no canary value survived, and it shows the
                # auditor what Datadog's scrubber actually stored.
                row["observed_message"] = observed
        results.append(row)
    return results


def overall_status(results: List[Dict[str, Any]]) -> str:
    outcomes = {r["outcome"] for r in results}
    if OUTCOME_LEAKED in outcomes:
        return STATUS_FAILED
    if OUTCOME_NOT_FOUND in outcomes:
        return STATUS_INCONCLUSIVE
    return STATUS_PASSED


def wait_for_events(
    client: DatadogClient,
    run_id: str,
    expected: int,
    wait_seconds: float,
    poll_seconds: float,
    sleep=time.sleep,
    clock=time.monotonic,
) -> List[Dict[str, Any]]:
    """Poll Logs Search until all canaries are indexed or the wait runs out."""
    query = f"@hermes.run_id:{run_id}"
    deadline = clock() + wait_seconds
    events: List[Dict[str, Any]] = []
    while True:
        events = client.search_logs(query)
        if len({_event_category(e) for e in events if _event_category(e)}) >= expected:
            return events
        if clock() >= deadline:
            return events
        sleep(poll_seconds)


# ---------------------------------------------------------------------------
# Receipt signing
# ---------------------------------------------------------------------------


def load_private_key(seed_hex: str) -> Ed25519PrivateKey:
    seed_hex = (seed_hex or "").strip()
    if len(seed_hex) != 64:
        raise ValueError("HERMES_ED25519_PRIVATE_KEY must be 64 hex characters (a 32-byte Ed25519 seed).")
    try:
        seed = bytes.fromhex(seed_hex)
    except ValueError as exc:
        raise ValueError("HERMES_ED25519_PRIVATE_KEY must be hex.") from exc
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_hex(private_key: Ed25519PrivateKey) -> str:
    raw = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    )
    return raw.hex()


def canonical_bytes(receipt: Dict[str, Any]) -> bytes:
    body = dict(receipt)
    body["signature"] = ""
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_receipt(receipt: Dict[str, Any], private_key: Ed25519PrivateKey) -> Dict[str, Any]:
    signed = dict(receipt)
    signed["signature_alg"] = SIGNATURE_ALG
    signed["public_key"] = public_key_hex(private_key)
    signed["signature"] = ""
    signed["signature"] = private_key.sign(canonical_bytes(signed)).hex()
    return signed


def build_receipt(
    *,
    run_id: str,
    site: str,
    service: str,
    ruleset: str,
    results: List[Dict[str, Any]],
    started_at: str,
    finished_at: str,
) -> Dict[str, Any]:
    counts = {
        "leaked": sum(1 for r in results if r["outcome"] == OUTCOME_LEAKED),
        "redacted": sum(1 for r in results if r["outcome"] == OUTCOME_REDACTED),
        "not_found": sum(1 for r in results if r["outcome"] == OUTCOME_NOT_FOUND),
    }
    return {
        "schema_version": RECEIPT_SCHEMA_VERSION,
        "test": "datadog-live-scrubber",
        "run_id": run_id,
        "datadog_site": site,
        "service": service,
        "ruleset": ruleset,
        "repository": os.environ.get("GITHUB_REPOSITORY", ""),
        "commit_sha": os.environ.get("GITHUB_SHA", ""),
        "github_run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "started_at": started_at,
        "finished_at": finished_at,
        "status": overall_status(results),
        "counts": counts,
        "canary_vectors": results,
        "synthetic_only": True,
    }


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def report_to_datadog(client: DatadogClient, receipt: Dict[str, Any]) -> None:
    status = receipt["status"]
    counts = receipt["counts"]
    tags = [
        "hermes:canary",
        f"hermes_status:{status.lower()}",
        f"service:{receipt['service']}",
        f"ruleset:{receipt['ruleset']}",
    ]
    client.send_gauges(
        {
            "hermes.canary.leaked": counts["leaked"],
            "hermes.canary.redacted": counts["redacted"],
            "hermes.canary.missing": counts["not_found"],
        },
        tags,
    )
    leaked = [r["category"] for r in receipt["canary_vectors"] if r["outcome"] == OUTCOME_LEAKED]
    missing = [r["category"] for r in receipt["canary_vectors"] if r["outcome"] == OUTCOME_NOT_FOUND]
    lines = [
        f"Run {receipt['run_id']}: {counts['redacted']} redacted, {counts['leaked']} leaked, {counts['not_found']} not found.",
    ]
    if leaked:
        lines.append("Leaked categories: " + ", ".join(leaked))
    if missing:
        lines.append("Not found in Logs Search: " + ", ".join(missing))
    alert_type = {STATUS_PASSED: "success", STATUS_FAILED: "error"}.get(status, "warning")
    client.send_event(
        title=f"Hermes PHI canary test {status}",
        text="\n".join(lines),
        alert_type=alert_type,
        tags=tags + [f"hermes_run:{receipt['run_id']}"],
    )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _bool_env(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw == "true"


def _write_github_output(values: Dict[str, str]) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as fh:
        for key, value in values.items():
            fh.write(f"{key}={value}\n")


def _write_step_summary(receipt: Dict[str, Any]) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    rows = "\n".join(
        f"| {r['category']} | {r['safe_harbor_label']} | {r['outcome']} |" for r in receipt["canary_vectors"]
    )
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(
            f"## Hermes live Datadog test: {receipt['status']}\n\n"
            f"Site `{receipt['datadog_site']}`, run `{receipt['run_id']}`.\n\n"
            "| Category | Safe Harbor identifier | Outcome |\n|---|---|---|\n"
            f"{rows}\n"
        )


def run(
    client: DatadogClient,
    private_key: Ed25519PrivateKey,
    *,
    service: str = "hermes-canary",
    ruleset: str = "hipaa-safe-harbor-16",
    wait_seconds: float = 120,
    poll_seconds: float = 10,
    report: bool = True,
    output_dir: str = "./hermes-evidence",
    run_id: Optional[str] = None,
    sleep=time.sleep,
    clock=time.monotonic,
) -> Dict[str, Any]:
    vectors = _load_ruleset(ruleset)
    run_id = run_id or uuid.uuid4().hex
    started_at = _now()
    client.send_logs(build_log_entries(vectors, run_id, service))
    events = wait_for_events(client, run_id, len(vectors), wait_seconds, poll_seconds, sleep=sleep, clock=clock)
    results = classify(vectors, events)
    receipt = sign_receipt(
        build_receipt(
            run_id=run_id,
            site=client.site,
            service=service,
            ruleset=ruleset,
            results=results,
            started_at=started_at,
            finished_at=_now(),
        ),
        private_key,
    )
    os.makedirs(output_dir, exist_ok=True)
    path = os.path.join(output_dir, f"hermes-datadog-receipt-{run_id}.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(receipt, fh, indent=2, sort_keys=True)
    receipt["_path"] = path
    if report:
        report_to_datadog(client, {k: v for k, v in receipt.items() if k != "_path"})
    return receipt


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--generate-key", action="store_true", help="print a new Ed25519 key pair and exit")
    args = parser.parse_args(argv)

    if args.generate_key:
        key = Ed25519PrivateKey.generate()
        seed = key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ).hex()
        print(f"HERMES_ED25519_PRIVATE_KEY={seed}")
        print(f"public key (share with auditors): {public_key_hex(key)}")
        return 0

    try:
        client = DatadogClient(
            api_key=os.environ.get("DD_API_KEY", "").strip(),
            app_key=os.environ.get("DD_APP_KEY", "").strip(),
            site=os.environ.get("DD_SITE", "datadoghq.com").strip() or "datadoghq.com",
        )
        private_key = load_private_key(os.environ.get("HERMES_ED25519_PRIVATE_KEY", ""))
        receipt = run(
            client,
            private_key,
            service=os.environ.get("DD_SERVICE", "hermes-canary").strip() or "hermes-canary",
            ruleset=os.environ.get("RULESET", "hipaa-safe-harbor-16").strip() or "hipaa-safe-harbor-16",
            wait_seconds=float(os.environ.get("HERMES_DD_WAIT_SECONDS", "120") or 120),
            poll_seconds=float(os.environ.get("HERMES_DD_POLL_SECONDS", "10") or 10),
            report=_bool_env("HERMES_DD_REPORT", True),
            output_dir=os.environ.get("OUTPUT_DIR", "./hermes-evidence") or "./hermes-evidence",
        )
    except (ValueError, DatadogError, requests.RequestException) as exc:
        print(f"::error::Hermes live Datadog test could not run: {exc}")
        _write_github_output({"datadog-status": "ERROR"})
        return 2

    status = receipt["status"]
    counts = receipt["counts"]
    print(
        f"Hermes live Datadog test {status}: {counts['redacted']} redacted, "
        f"{counts['leaked']} leaked, {counts['not_found']} not found. Receipt: {receipt['_path']}"
    )
    _write_github_output({"datadog-status": status, "datadog-receipt-path": receipt["_path"]})
    _write_step_summary(receipt)

    if status == STATUS_FAILED:
        print("::error::At least one synthetic PHI canary reached Datadog without being redacted.")
        return 1 if _bool_env("FAIL_ON_LEAK", False) else 0
    if status == STATUS_INCONCLUSIVE:
        print(
            "::warning::Some canaries never appeared in Logs Search. Check index exclusion filters, "
            "the logs_read_data permission, or raise the wait time."
        )
        return 1 if _bool_env("FAIL_ON_INCONCLUSIVE", False) else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
