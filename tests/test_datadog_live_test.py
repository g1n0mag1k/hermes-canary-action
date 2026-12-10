"""Tests for the live Datadog scrubber test. Datadog is mocked; nothing is sent."""

from __future__ import annotations

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import datadog_live_test as dlt  # noqa: E402
import verify_live_receipt as vlr  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

SEED = "11" * 32


class FakeResponse:
    def __init__(self, status_code: int = 202, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


class FakeDatadog:
    """Stands in for requests.Session and simulates a Datadog org.

    `scrub` is applied to each canary message on intake, like Sensitive Data
    Scanner would be. `drop` lists categories that never get indexed.
    """

    def __init__(self, scrub=lambda category, message: "[REDACTED]", drop=(), status_override=None):
        self.scrub = scrub
        self.drop = set(drop)
        self.status_override = status_override or {}
        self.stored = []
        self.calls = []

    def post(self, url, headers=None, data=None, timeout=None):
        body = json.loads(data)
        self.calls.append({"url": url, "headers": headers, "body": body})
        for fragment, code in self.status_override.items():
            if fragment in url:
                return FakeResponse(code)
        if url.endswith("/api/v2/logs"):
            for entry in body:
                category = entry["hermes"]["category"]
                if category in self.drop:
                    continue
                self.stored.append(
                    {
                        "id": f"evt-{len(self.stored)}",
                        "type": "log",
                        "attributes": {
                            "message": self.scrub(category, entry["message"]),
                            "service": entry["service"],
                            "timestamp": "2026-12-10T15:00:00.000Z",
                            "tags": entry["ddtags"].split(","),
                            "attributes": {"hermes": dict(entry["hermes"])},
                        },
                    }
                )
            return FakeResponse(202)
        if url.endswith("/api/v2/logs/events/search"):
            run_id = body["filter"]["query"].split(":", 1)[1]
            data = [e for e in self.stored if e["attributes"]["attributes"]["hermes"]["run_id"] == run_id]
            return FakeResponse(200, {"data": data})
        return FakeResponse(202)

    def urls(self):
        return [c["url"] for c in self.calls]


def make_client(fake, site="datadoghq.com"):
    return dlt.DatadogClient(api_key="api", app_key="app", site=site, session=fake, retries=1, backoff_seconds=0)


def run(fake, tmp_path, **kwargs):
    return dlt.run(
        make_client(fake),
        dlt.load_private_key(SEED),
        output_dir=str(tmp_path),
        wait_seconds=kwargs.pop("wait_seconds", 0),
        poll_seconds=0,
        sleep=lambda s: None,
        **kwargs,
    )


def strip_path(receipt):
    return {k: v for k, v in receipt.items() if k != "_path"}


def test_all_redacted_passes_and_receipt_verifies(tmp_path):
    fake = FakeDatadog()
    receipt = run(fake, tmp_path, report=False)
    assert receipt["status"] == dlt.STATUS_PASSED
    assert receipt["counts"] == {"leaked": 0, "redacted": 16, "not_found": 0}
    assert all(r["observed_message"] == "[REDACTED]" for r in receipt["canary_vectors"])
    with open(receipt["_path"], encoding="utf-8") as fh:
        on_disk = json.load(fh)
    assert vlr.verify(on_disk) is None
    assert vlr.verify(on_disk, dlt.public_key_hex(dlt.load_private_key(SEED))) is None


def test_one_leak_fails_and_hides_the_leaked_value(tmp_path):
    fake = FakeDatadog(scrub=lambda category, message: message if category == "ssn" else "[REDACTED]")
    receipt = run(fake, tmp_path, report=False)
    assert receipt["status"] == dlt.STATUS_FAILED
    ssn = next(r for r in receipt["canary_vectors"] if r["category"] == "ssn")
    assert ssn["outcome"] == dlt.OUTCOME_LEAKED
    assert "observed_message" not in ssn
    assert "observed_sha256" in ssn


def test_partial_redaction_still_counts_as_leak(tmp_path, monkeypatch):
    # Names carry two values; masking only the first must still fail.
    vectors = dlt._load_ruleset("hipaa-safe-harbor-16")
    monkeypatch.setattr(dlt, "_load_ruleset", lambda ruleset: vectors)
    names = next(v for v in vectors if v.category == "names")
    first, second = [n for n in names.needle.split("|") if n][:2]
    assert second in names.sample

    def scrub(category, message):
        return message.replace(first, "[NAME]") if category == "names" else "[REDACTED]"

    receipt = run(FakeDatadog(scrub=scrub), tmp_path, report=False)
    row = next(r for r in receipt["canary_vectors"] if r["category"] == "names")
    assert row["outcome"] == dlt.OUTCOME_LEAKED


def test_leak_into_custom_attribute_is_caught(tmp_path):
    vectors = dlt._load_ruleset("hipaa-safe-harbor-16")
    ssn_needle = next(v for v in vectors if v.category == "ssn").needle.split("|")[0]
    event = {
        "attributes": {
            "message": "[REDACTED]",
            "attributes": {"hermes": {"run_id": "x", "category": "ssn"}, "copied": ssn_needle},
            "tags": [],
        }
    }
    results = dlt.classify(vectors, [event])
    ssn = next(r for r in results if r["category"] == "ssn")
    assert ssn["outcome"] == dlt.OUTCOME_LEAKED


def test_missing_canaries_are_inconclusive(tmp_path):
    fake = FakeDatadog(drop={"vins", "fax"})
    receipt = run(fake, tmp_path, report=False)
    assert receipt["status"] == dlt.STATUS_INCONCLUSIVE
    assert receipt["counts"]["not_found"] == 2


def test_leak_outranks_missing(tmp_path):
    fake = FakeDatadog(scrub=lambda c, m: m if c == "email" else "x", drop={"vins"})
    assert run(fake, tmp_path, report=False)["status"] == dlt.STATUS_FAILED


def test_polls_until_wait_runs_out(tmp_path):
    fake = FakeDatadog(drop={"vins"})
    ticks = iter([0, 5, 10, 15, 999])
    receipt = dlt.run(
        make_client(fake),
        dlt.load_private_key(SEED),
        output_dir=str(tmp_path),
        wait_seconds=12,
        poll_seconds=5,
        report=False,
        sleep=lambda s: None,
        clock=lambda: next(ticks),
    )
    searches = [u for u in fake.urls() if u.endswith("/events/search")]
    assert len(searches) == 3
    assert receipt["status"] == dlt.STATUS_INCONCLUSIVE


def test_log_entries_carry_run_id_and_no_extra_values():
    vectors = dlt._load_ruleset("hipaa-safe-harbor-16")
    entries = dlt.build_log_entries(vectors, "run123", "svc")
    assert len(entries) == 16
    for entry, vector in zip(entries, vectors):
        assert entry["hermes"] == {"run_id": "run123", "category": vector.category}
        assert "hermes_run:run123" in entry["ddtags"]
        # The synthetic value travels only in the message.
        without_message = json.dumps({k: v for k, v in entry.items() if k != "message"})
        assert not any(n and n in without_message for n in vector.needle.split("|"))


def test_requests_hit_the_right_hosts_and_headers(tmp_path):
    fake = FakeDatadog()
    dlt.run(
        make_client(fake, site="datadoghq.eu"),
        dlt.load_private_key(SEED),
        output_dir=str(tmp_path),
        wait_seconds=0,
        poll_seconds=0,
        sleep=lambda s: None,
    )
    by_url = {c["url"]: c for c in fake.calls}
    intake = by_url["https://http-intake.logs.datadoghq.eu/api/v2/logs"]
    assert intake["headers"]["DD-API-KEY"] == "api"
    assert "DD-APPLICATION-KEY" not in intake["headers"]
    search = by_url["https://api.datadoghq.eu/api/v2/logs/events/search"]
    assert search["headers"]["DD-APPLICATION-KEY"] == "app"
    assert "https://api.datadoghq.eu/api/v1/events" in by_url
    series = by_url["https://api.datadoghq.eu/api/v2/series"]["body"]["series"]
    assert {s["metric"] for s in series} == {
        "hermes.canary.leaked",
        "hermes.canary.redacted",
        "hermes.canary.missing",
    }
    assert all(s["type"] == 3 for s in series)


def test_report_sends_error_event_on_leak(tmp_path, monkeypatch):
    vectors = dlt._load_ruleset("hipaa-safe-harbor-16")
    monkeypatch.setattr(dlt, "_load_ruleset", lambda ruleset: vectors)
    fake = FakeDatadog(scrub=lambda c, m: m if c == "ssn" else "[REDACTED]")
    run(fake, tmp_path, report=True)
    event = next(c for c in fake.calls if c["url"].endswith("/api/v1/events"))["body"]
    assert event["alert_type"] == "error"
    assert "ssn" in event["text"]
    # The event names the category but never repeats the canary value.
    ssn_needle = next(v for v in vectors if v.category == "ssn").needle
    assert ssn_needle not in json.dumps(event)
    series = next(c for c in fake.calls if c["url"].endswith("/api/v2/series"))["body"]["series"]
    leaked = next(s for s in series if s["metric"] == "hermes.canary.leaked")
    assert leaked["points"][0]["value"] == 1.0


def test_rejected_key_raises_clear_error(tmp_path):
    fake = FakeDatadog(status_override={"http-intake": 403})
    with pytest.raises(dlt.DatadogError, match="HTTP 403"):
        run(fake, tmp_path, report=False)


def test_retries_on_rate_limit_then_fails():
    fake = FakeDatadog(status_override={"events/search": 429})
    with pytest.raises(dlt.DatadogError, match="HTTP 429"):
        make_client(fake).search_logs("q")
    assert len([u for u in fake.urls() if u.endswith("/events/search")]) == 2


def test_unknown_site_is_rejected():
    with pytest.raises(ValueError, match="Unsupported Datadog site"):
        dlt.DatadogClient(api_key="a", app_key="b", site="evil.example.com")


def test_tampered_receipt_fails_verification(tmp_path):
    receipt = strip_path(run(FakeDatadog(), tmp_path, report=False))
    tampered = dict(receipt, status="PASSED", counts={"leaked": 0, "redacted": 15, "not_found": 1})
    assert vlr.verify(tampered) is not None


def test_receipt_signed_by_other_key_fails_when_pinned(tmp_path):
    receipt = strip_path(run(FakeDatadog(), tmp_path, report=False))
    other = Ed25519PrivateKey.generate()
    resigned = dlt.sign_receipt({k: v for k, v in receipt.items() if k not in ("signature",)}, other)
    assert vlr.verify(resigned) is None  # self-consistent
    assert vlr.verify(resigned, dlt.public_key_hex(dlt.load_private_key(SEED))) is not None


def test_bad_private_key_is_rejected():
    with pytest.raises(ValueError):
        dlt.load_private_key("abc")
    with pytest.raises(ValueError):
        dlt.load_private_key("zz" * 32)


def test_main_reports_error_without_keys(monkeypatch, tmp_path, capsys):
    for name in ("DD_API_KEY", "DD_APP_KEY", "HERMES_ED25519_PRIVATE_KEY"):
        monkeypatch.delenv(name, raising=False)
    out = tmp_path / "out.txt"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    assert dlt.main([]) == 2
    assert "datadog-status=ERROR" in out.read_text()


def test_generate_key_prints_a_usable_seed(capsys):
    assert dlt.main(["--generate-key"]) == 0
    line = capsys.readouterr().out.splitlines()[0]
    seed = line.split("=", 1)[1]
    dlt.load_private_key(seed)


def test_verifier_cli(tmp_path):
    receipt = run(FakeDatadog(), tmp_path, report=False)
    assert vlr.main([receipt["_path"]]) == 0
    assert vlr.main([receipt["_path"], "--public-key", "00" * 32]) == 1
