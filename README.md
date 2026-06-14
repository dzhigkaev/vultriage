# vultriage

[![CI](https://github.com/dzhigkaev/vultriage/actions/workflows/ci.yml/badge.svg)](https://github.com/dzhigkaev/vultriage/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

**Triage container vulnerability scanner output: dedupe it, enrich it with real exploit
intelligence, and surface what to fix _first_.**

Your scanner says you have 800 vulnerabilities. vultriage tells you which 12 actually
matter today. It reads [Trivy](https://github.com/aquasecurity/trivy),
[Grype](https://github.com/anchore/grype), or SARIF output, deduplicates the noise,
enriches every CVE with [EPSS](https://www.first.org/epss/) (exploit probability) and the
[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog (known
exploited), then ranks findings by exploitability instead of raw severity.

It's a single CLI with no servers, no database, and no state — run it locally or drop it
into CI. Nothing to host, nothing to pay for when idle.

## Why

CVSS severity alone is a poor work queue: a `CRITICAL` nobody is exploiting often matters
less than a `HIGH` that's on CISA KEV. vultriage reorders findings around the questions
that actually predict risk:

- **Is it being exploited right now?** → CISA KEV
- **Is it likely to be exploited soon?** → EPSS
- ...then severity / CVSS as a tiebreaker.

## Install

```bash
pip install vultriage          # once published
# or, from a clone:
pip install -e ".[dev]"
```

## Usage

```bash
# Triage an existing Trivy scan (scanner format is autodetected)
trivy image --format json nginx:latest > scan.json
vultriage triage scan.json

# Or let vultriage run Trivy for you (if the binary is installed)
vultriage triage --image nginx:latest

# Pipe from stdin
trivy image --format json nginx:latest | vultriage triage -

# Grype and SARIF work too
grype -o json nginx:latest | vultriage triage -
```

### Output formats

```bash
vultriage triage scan.json -f table      # rich terminal table (default)
vultriage triage scan.json -f markdown   # great for PR comments / CI summaries
vultriage triage scan.json -f json       # machine-readable
vultriage triage scan.json -f markdown -o report.md
```

### Fail a CI build on policy

`--fail-on` is repeatable; the command exits `1` if any finding matches:

```bash
vultriage triage scan.json \
  --fail-on kev \
  --fail-on severity:CRITICAL \
  --fail-on epss:0.5
```

| Condition | Meaning |
|---|---|
| `kev` | Any finding on the CISA KEV catalog |
| `severity:CRITICAL` | Severity at or above the given level |
| `cvss:9.0` | Normalized CVSS ≥ value |
| `epss:0.5` | EPSS score ≥ value |

### Suppress accepted-risk / false-positive CVEs

Silence specific CVEs without losing the audit trail. Suppressions need a reason
and can carry an expiry, so risk acceptances don't live forever (expired ones are
ignored and a warning is printed).

```bash
# One-off, inline:
vultriage triage scan.json --ignore CVE-2021-44228 --ignore CVE-2020-0001

# Or a checked-in file (auto-loaded from .vultriage-ignore.yaml in the cwd):
vultriage triage scan.json --ignore-file .vultriage-ignore.yaml
```

```yaml
# .vultriage-ignore.yaml
suppressions:
  - cve: CVE-2021-44228
    reason: "Not reachable; log4j not used at runtime"
    expires: 2026-12-31
  - cve: CVE-2020-0001
    package: zlib          # optional: scope to one package
    reason: "Accepted risk, tracked in JIRA-1234"
```

### Other flags

| Flag | Purpose |
|---|---|
| `--offline` | Skip EPSS/KEV lookups (rank by severity/CVSS only) |
| `--min-severity HIGH` | Drop low-severity findings before triage |
| `--top 20` / `-n 20` | Show only the top N findings |
| `--ignore CVE-…` | Suppress a CVE (repeatable) |
| `--ignore-file FILE` | YAML suppression file (default: `.vultriage-ignore.yaml`) |
| `--source trivy` | Force a parser instead of autodetecting |
| `--no-cache` | Disable the on-disk KEV cache |

EPSS/KEV lookups automatically **retry transient failures** (429/5xx/network) with
exponential backoff (honoring `Retry-After`), so a one-off API hiccup won't drop
your enrichment.

## Priority buckets

| Bucket | Rule |
|---|---|
| **P0** | Actively exploited (KEV) or EPSS ≥ 0.5 |
| **P1** | CRITICAL severity, CVSS ≥ 9.0, or EPSS ≥ 0.10 |
| **P2** | HIGH severity or CVSS ≥ 7.0 |
| **P3** | Everything else |

## Use as a library

```python
import json
from vultriage import triage

report = triage(json.load(open("scan.json")))
for f in report.findings:          # already sorted, most urgent first
    print(f.cve_id, f.epss_score, f.is_kev)
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success, no policy violations |
| `1` | Policy violation(s) (`--fail-on` matched) |
| `2` | Usage or runtime error |

## License

Apache-2.0
