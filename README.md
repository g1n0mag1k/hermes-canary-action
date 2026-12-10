[![Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-Hermes%20PHI%20Canary-blue?logo=github)](https://github.com/marketplace/actions/hermes-phi-canary)
[![Version](https://img.shields.io/github/v/release/g1n0mag1k/hermes-canary-action?label=version)](https://github.com/g1n0mag1k/hermes-canary-action/releases)
[![License](https://img.shields.io/github/license/g1n0mag1k/hermes-canary-action)](LICENSE)
[![HIPAA](https://img.shields.io/badge/HIPAA-Safe%20Harbor%2016-brightgreen)](https://www.hhs.gov/hipaa/for-professionals/privacy/special-topics/de-identification/index.html)

# hermes-canary-action

Zero-PHI-egress synthetic PHI canary tests and tamper-evident compliance receipts for healthtech CI/CD pipelines. Drop this composite GitHub Action into your workflow to verify that error monitoring scrubbers (for example Sentry `before_send`, Relay processors, or Drata CCT-linked policies) redact all **16 HIPAA Safe Harbor** identifier categories before telemetry leaves your boundary.

## How zero-PHI-egress canary mechanics work

Traditional PHI tests often require copying realistic patient data into staging or sending payloads to third-party observability vendors. That increases breach surface and complicates BAA scope.

Hermes uses **synthetic canaries** only: fixed, obviously fake Safe Harbor patterns (names, MRNs, SSN-shaped strings, and so on) embedded in a controlled harness. The runner:

1. **Materializes** one vector per Safe Harbor category (16 total).
2. **Applies** the selected scrubber ruleset (`hipaa-safe-harbor-16` by default) the same way an in-process or Sentry-side scrubber should.
3. **Detects leaks** if any raw canary token survives redaction.
4. **Optionally validates Sentry DSN** by scrubbing *before* any network call; only redacted probe metadata is emitted when a DSN is configured.
5. **Writes a cryptographic receipt** (JSON) to your workspace for auditors, GRC tools, or Hermes Relay Pro.

No real patient data is used. Canary strings never leave the runner in cleartext when scrubbing succeeds.

### Safe Harbor categories exercised

The 18 identifiers enumerated in **45 CFR § 164.514(b)(2)(i)** (the Safe Harbor de-identification method). Hermes exercises the 16 that can be represented as discrete test vectors in a CI pipeline (geographic data sub-state and "any other unique identifying number" are covered by the MRN/account vectors rather than dedicated canaries).

| # | Category (45 CFR § 164.514(b)(2)(i)) | Example canary shape |
|---|---------------------------------------|----------------------|
| 1 | Names | `Patient: Jane Q. Public` |
| 2 | Dates (except year) | `03/15/2024`, ISO dates |
| 3 | Phone numbers | `(415) 555-0199` |
| 4 | Fax numbers | `Fax: 415-555-0100` |
| 5 | Email addresses | `user@example-clinic.org` |
| 6 | SSNs | `123-45-6789` |
| 7 | Medical record numbers (MRN) | `MRN: 0049281736` |
| 8 | Health plan beneficiary numbers | `PLAN# HPLN…` |
| 9 | Account numbers | `ACCT# …` |
| 10 | Certificate / license numbers | `LIC# CA-MED-…` |
| 11 | VINs and serial numbers | 17-character VIN |
| 12 | Device identifiers and serial numbers | `SERIAL SN-…` |
| 13 | Web URLs | `https://…` |
| 14 | IP addresses | IPv4 literals |
| 15 | Biometric identifiers | `BIO#` hex templates |
| 16 | Full-face photographs | `data:image/jpeg;base64,…` marker |

## Free tier

- Full 16-category synthetic Safe Harbor canary harness
- Local JSON compliance receipts (HMAC-SHA256 signed) on every run
- PR comment with pass/fail summary

## Quick start

```yaml
name: PHI scrubber canary

on:
  pull_request:
  schedule:
    - cron: '0 6 * * 1'  # Weekly Monday 06:00 UTC

jobs:
  hermes-canary:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683  # v4.2.2

      - name: Run Hermes PHI canary
        uses: g1n0mag1k/hermes-canary-action@v1
        with:
          signing-key: ${{ secrets.HERMES_SIGNING_KEY }}
          sentry-dsn: ${{ secrets.SENTRY_DSN }}
          ruleset: hipaa-safe-harbor-16
          fail-on-leak: 'true'
          output-dir: ./hermes-evidence

      - name: Upload compliance receipt
        if: always()
        uses: actions/upload-artifact@6f51ac03b9356f520e9adb1b1b7802705f340c2b  # v4.6.2
        with:
          name: hermes-receipt
          path: ./hermes-evidence/*.json
```

> **First-time setup:** Generate your signing key once and store it as a repository secret:
> ```bash
> openssl rand -hex 32
> # → paste output into Settings → Secrets → HERMES_SIGNING_KEY
> ```

### PR comment

When triggered on a pull request, Hermes posts a pass/fail summary comment automatically (requires `pull-requests: write` permission). Set `post-comment: 'false'` to disable.

## Hermes Relay Pro

**[Subscribe at hermesrelay.dev/canary →](https://hermesrelay.dev/canary)** — Launch pricing: $29/month per repository.

When you attach a **Hermes Relay Pro** license key, the action enables drift detection against prior baselines. Receipt signing with **HMAC-SHA256** is available on the **free tier** as well — no Pro license required. No data is uploaded to Hermes servers — signing is done on the runner. Drata (and similar GRC platforms) can ingest the signed receipt artifacts via CCT sync to prove continuous scrubber verification tied to `repository` and `commit_sha`.

```yaml
      - name: Run Hermes PHI canary (Pro)
        id: canary
        uses: g1n0mag1k/hermes-canary-action@v1
        with:
          signing-key: ${{ secrets.HERMES_SIGNING_KEY }}
          license-key: ${{ secrets.KEYGEN_LICENSE_KEY }}
          ruleset: hipaa-safe-harbor-16
          fail-on-leak: 'true'
          output-dir: ./hermes-evidence

      - name: Surface receipt path
        run: echo "Receipt at ${{ steps.canary.outputs.receipt-path }}"
```

## Pro license validation

When `license-key` is set, Hermes validates it against the Keygen.sh license API before running:

```
POST https://api.keygen.sh/v1/accounts/rogersandy90/licenses/actions/validate-key
```

An invalid or expired key causes the action to **exit non-zero** with a clear error message. A network error during validation (`error` status) also exits non-zero. When no `license-key` is provided, the action runs in **free-tier mode** — canary harness and receipt signing still work, but drift detection is disabled. The `license-status` output reports one of: `valid`, `invalid`, `error`, or `free-tier`.

## Inputs

| Input | Required | Type | Default | Description |
|-------|----------|------|---------|-------------|
| `signing-key` | **Yes** | `string` | — | 64-hex-char HMAC-SHA256 signing key. Generate: `openssl rand -hex 32`. Store as `HERMES_SIGNING_KEY` secret. |
| `license-key` | No | `string` | `''` | Keygen.sh Pro license key for drift detection and Pro features. Store as `HERMES_LICENSE_KEY` secret. |
| `sentry-dsn` | No | `string` | `''` | Sentry project DSN. The harness performs local pre-egress scrubber verification only; no data is sent to Sentry. |
| `ruleset` | No | `string` | `hipaa-safe-harbor-16` | Scrubber ruleset identifier. Currently only `hipaa-safe-harbor-16` is supported. |
| `schedule` | No | `string` | `''` | Cron expression for scheduled runs (e.g. `0 6 * * 1`). Recorded in the receipt for audit trail. |
| `baseline-receipt` | No | `string` | `''` | Path to a prior `hermes-canary-receipt-*.json` for drift detection (Pro). Download from a previous run artifact. |
| `fail-on-drift` | No | `boolean` | `'false'` | Exit non-zero when scrubber drift is detected against the baseline (Pro). |
| `fail-on-leak` | No | `boolean` | `'false'` | Exit non-zero when any PHI canary token survives scrubbing. |
| `output-dir` | No | `string` | `./hermes-evidence` | Directory where the signed JSON receipt is written. |
| `output-format` | No | `string` | `json` | Receipt output format — `json`, `summary`, or `both`. **Reserved for future use; only `json` output is produced in the current release.** |
| `post-comment` | No | `boolean` | `'true'` | Post a pass/fail summary comment to the pull request. Requires `pull-requests: write`. |

## Outputs

| Output | Description |
|--------|-------------|
| `status` | `PASSED` or `FAILED` based on canary harness outcome. |
| `receipt-path` | Absolute path to the signed JSON receipt on the runner. |
| `receipt` | Base64-encoded signed receipt JSON for downstream GRC gates. |
| `drift-detected` | Whether scrubber drift was detected against the baseline (`true`/`false`). |
| `comment-url` | URL of the pull request comment posted by Hermes, if any. |
| `license-status` | Keygen license validation result: `valid`, `invalid`, `error`, or `free-tier`. |

## Live Datadog test (preview)

The steps above prove that **Hermes's own** scrubbers catch every canary. The live Datadog test answers a different question: does **your** Datadog account redact PHI before it is stored?

When you set `datadog-api-key`, the action runs a second step that:

1. Sends the 16 synthetic canaries to your Datadog log intake, one log per Safe Harbor category, tagged `hermes_run:<run id>`.
2. Polls Datadog Logs Search until the logs are indexed (default wait 120 seconds).
3. Marks each canary **redacted** (stored with no canary value left), **leaked** (a canary value is still visible in the message, attributes or tags) or **not found** (never appeared in search).
4. Writes an **Ed25519-signed** receipt, `hermes-datadog-receipt-<run id>.json`, to `output-dir`. Leaked values are stored only as SHA-256 hashes.
5. Optionally sends the result back to Datadog as an event and as `hermes.canary.leaked`, `hermes.canary.redacted` and `hermes.canary.missing` gauges.

```yaml
      - name: Hermes PHI canary with live Datadog test
        uses: g1n0mag1k/hermes-canary-action@feature/datadog-live-test
        with:
          signing-key: ${{ secrets.HERMES_SIGNING_KEY }}
          datadog-api-key: ${{ secrets.DD_API_KEY }}
          datadog-app-key: ${{ secrets.DD_APP_KEY }}
          datadog-site: datadoghq.com
          datadog-signing-key: ${{ secrets.HERMES_ED25519_PRIVATE_KEY }}
          datadog-fail-on-leak: 'true'
```

| Input | Default | Description |
|-------|---------|-------------|
| `datadog-api-key` | `''` | Datadog API key. Leave empty to skip the live test. |
| `datadog-app-key` | `''` | Application key with `logs_read_data`. Required with the API key. |
| `datadog-site` | `datadoghq.com` | `datadoghq.com`, `us3.datadoghq.com`, `us5.datadoghq.com`, `datadoghq.eu`, `ap1.datadoghq.com`, `ap2.datadoghq.com` or `ddog-gov.com`. |
| `datadog-signing-key` | `''` | Ed25519 private seed, 64 hex chars. Generate with `python datadog_live_test.py --generate-key`. |
| `datadog-service` | `hermes-canary` | Service name on the canary logs. |
| `datadog-wait-seconds` | `120` | How long to wait for indexing. |
| `datadog-report` | `true` | Send the event and metrics back to Datadog. |
| `datadog-fail-on-leak` | `false` | Exit non-zero when any canary leaks. |

Outputs: `datadog-status` (`PASSED`, `FAILED`, `INCONCLUSIVE` or `ERROR`) and `datadog-receipt-path`.

**Dashboard and alert.** Import `datadog/dashboard.json` (Dashboards → New → Import JSON) and create `datadog/monitor.json` through the Monitors API or UI. The monitor fires when `hermes.canary.leaked` is above zero.

**Verify a live receipt.** Pin the public key you gave your auditor:

```bash
python scripts/verify_live_receipt.py hermes-evidence/hermes-datadog-receipt-*.json --public-key <hex>
```

**Claims and limits.**

- The canaries are synthetic. No real PHI is generated or sent, but the test does send synthetic PHI-shaped strings to your Datadog org on purpose. Use a non-production org or a dedicated service if your policy requires it.
- A pass proves that these 16 canary patterns were redacted for logs sent through the HTTP intake with `source:hermes-canary`. It doesn't prove that every log pipeline, index or product (APM, RUM) in your org redacts PHI.
- **Not found** usually means an index exclusion filter, a missing `logs_read_data` permission or slow indexing. It is reported as `INCONCLUSIVE`, never as a pass.
- Datadog's Sensitive Data Scanner is configured by you. Hermes tests it; it doesn't configure it.
- If the main canary step fails with `fail-on-leak: 'true'`, the live Datadog step is skipped for that run.

## Receipt schema

Every run writes a signed JSON receipt to `output-dir` (default `./hermes-evidence`). The `signature` and `hmac_sha256` fields contain the HMAC-SHA256 over the canonical receipt body (both fields set to `""` before hashing). The `signed` field is `true` once the signature is written.

```json
{
  "schema_version": "1.0",
  "receipt_id": "550e8400-e29b-41d4-a716-446655440000",
  "run_id": "12345678901",
  "workflow_name": "CI",
  "repository": "your-org/your-repo",
  "commit_sha": "abc123def456abc123def456abc123def456abc123",
  "triggered_by": "octocat (push)",
  "schedule": "",
  "ruleset": "hipaa-safe-harbor-16",
  "status": "PASSED",
  "token_count": 16,
  "categories_tested": [
    "names", "dates", "phone_numbers", "fax", "email", "ssn",
    "mrn", "health_plan_ids", "account_numbers", "license_numbers",
    "vins", "device_serials", "web_urls", "ip_addresses",
    "biometric_ids", "full_face_photos"
  ],
  "categories_detected": [
    "names", "dates", "phone_numbers", "fax", "email", "ssn",
    "mrn", "health_plan_ids", "account_numbers", "license_numbers",
    "vins", "device_serials", "web_urls", "ip_addresses",
    "biometric_ids", "full_face_photos"
  ],
  "categories_missed": [],
  "controls_verified": [
    "names", "dates", "phone_numbers", "fax", "email", "ssn",
    "mrn", "health_plan_ids", "account_numbers", "license_numbers",
    "vins", "device_serials", "web_urls", "ip_addresses",
    "biometric_ids", "full_face_photos"
  ],
  "summary": {
    "vectors_tested": 16,
    "canaries_intercepted": 16,
    "leaks_detected": 0
  },
  "drift": {
    "evaluated": false,
    "baseline_path": "",
    "baseline_run_id": "",
    "drift_detected": false,
    "new_leaks": [],
    "resolved_leaks": [],
    "stopped_detecting": []
  },
  "timestamp": "2026-10-02T06:00:00Z",
  "keygen_license_fingerprint": "",
  "signed": true,
  "signature": "a1b2c3d4e5f6...",
  "hmac_sha256": "a1b2c3d4e5f6..."
}
```

## Verifying a receipt

Use the bundled verifier script:

```bash
python scripts/verify_receipt.py hermes-evidence/hermes-canary-receipt-*.json "$HERMES_SIGNING_KEY"
```

Or verify programmatically — **both `"signature"` and `"hmac_sha256"` must be zeroed before hashing**:

```python
import hmac, hashlib, json

def verify_receipt(receipt: dict, signing_key: str) -> bool:
    # Zero BOTH signature fields before computing the canonical body
    body = {**receipt, "signature": "", "hmac_sha256": ""}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    expected = hmac.new(
        signing_key.encode("utf-8"),   # raw UTF-8 key — NOT hex-decoded bytes
        msg=canonical.encode("utf-8"),
        digestmod=hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected, receipt.get("signature", ""))
```

## Local development

```bash
python3 -m pip install -r requirements.txt
export SIGNING_KEY=$(openssl rand -hex 32)   # generate a local test key
export RULESET=hipaa-safe-harbor-16
export OUTPUT_DIR=./hermes-evidence
export FAIL_ON_LEAK=false
python3 entrypoint.py

# tests (Datadog is mocked; nothing is sent)
python3 -m pip install pytest
python3 -m pytest -q tests
```

## License

Open source — see repository license file for terms.
