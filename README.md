# Context Hygiene

[![CI](https://github.com/mhafizhan-creator/context-hygiene/actions/workflows/test.yml/badge.svg)](https://github.com/mhafizhan-creator/context-hygiene/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/mhafizhan-creator/context-hygiene/blob/main/LICENSE)
[![Marketplace](https://img.shields.io/badge/Marketplace-Context%20Hygiene-lightgray)](https://github.com/marketplace/actions/context-hygiene-secret-scanner)

**[Live site](https://mhafizhan-creator.github.io/context-hygiene/)** · **[Live blocked PR](https://github.com/mhafizhan-creator/context-hygiene-demo/pull/2)** · **[See one fixed](https://github.com/mhafizhan-creator/context-hygiene-demo/pull/1)**

A GitHub Action that reads the lines your pull request adds, finds hardcoded credentials, posts a redacted report, and fails the check — so nothing secret ever reaches your default branch.

---

## The problem

One line. That is all it takes:

```
DB_PASSWORD="${DB_PASSWORD}"
AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID}"
STRIPE_KEY="${STRIPE_KEY}"
```

It gets committed, merged, shipped — and then spent on a cloud bill over a weekend or leaked to a competitor before you notice. GitHub's native scanning is free on public repos, but it will not block a merge on its own, and nothing stops a teammate from pushing a secret to a private repo.

**Context Hygiene** is the gate that catches it before merge.

---

## What it does

| Feature | What it means |
|---|---|
| **Scans only added lines** | Your PR's changes are checked. Legacy secrets from 2019 will not block you on day one. |
| **20 detectors** | AWS keys, GitHub tokens, Stripe (live and test), OpenAI, Anthropic, Slack, Google, SendGrid, Twilio, Mailgun, npm, PyPI, Azure storage, database URLs with inline passwords, private key blocks, JWTs — plus a generic `password = "..."` rule and a high-entropy heuristic. |
| **Graded severity** | Every finding is critical, high, medium, or low. You choose what blocks a merge; the rest are reported only. |
| **Never prints the secret** | Findings are masked in the comment and the job log: `AKIA************LE (20 chars)`. A secret scanner that echoes secrets into a PR comment is a liability, not a product. |
| **Reports blind spots** | Files GitHub refuses to diff (binary, generated, very large) are named as unreviewed. It never pretends they were clean. |
| **Silent when clean** | No findings means no comment, and any previous alarm is rewritten to "resolved" instead of left as a stale alarm. |
| **Fails closed** | If it cannot fetch, parse, or see, the check goes red. A scanner that cannot see must not pass a pull request. |
| **SARIF output** | Writes `context-hygiene.sarif` so findings appear in GitHub's Security → Code scanning tab, annotated on the exact diff lines. |

---

## Install

Add this to your repo at `.github/workflows/secret-scan.yml`:

```yaml
name: Secret scan
on:
  pull_request:
    types: [opened, synchronize, reopened]

permissions:
  contents: read
  pull-requests: write

jobs:
  context-hygiene:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: mhafizhan-creator/context-hygiene@v1
```

That is the whole installation. No API key, no account, no server, no credit card.

### Pin to a commit, not to `@v1`

`@v1` is a tag, and tags can move. For a security gate, pin to the exact commit:

```yaml
      - uses: mhafizhan-creator/context-hygiene@<full-commit-sha>
```

Get the current hash with:

```bash
git ls-remote https://github.com/mhafizhan-creator/context-hygiene refs/tags/v1
```

### Optional configuration

Copy [`examples/.context-hygiene.json`](examples/.context-hygiene.json) to your repo root:

```json
{ "allow": ["^tests/fixtures/"], "skip_files": ["^vendor/"] }
```

Both keys are regular expressions matched against the changed file's path. A missing or invalid config is not an error — a broken config should never silence the scanner.

### Choosing what blocks a merge

Every finding is graded. `fail-on-severity` decides where the line is:

```yaml
      - uses: mhafizhan-creator/context-hygiene@v1
        with:
          fail-on-severity: high    # critical + high block; medium and low are reported only
```

| Severity | What's included |
|---|---|
| **critical** | AWS keys, GitHub tokens, Stripe live, OpenAI, Anthropic, Azure storage, database URLs, private key blocks |
| **high** | Slack, Google, SendGrid, Twilio, Mailgun, npm, PyPI |
| **medium** | Hardcoded `password`/`token` assignments, JWTs, high-entropy strings |
| **low** | Stripe test keys |

Default is `low` — everything blocks. Findings below the threshold still appear in the comment and job summary; they just do not fail the check.

### Code scanning (SARIF)

The action writes `context-hygiene.sarif`. Upload it and findings appear in the repository's **Security → Code scanning** tab, annotated on the exact diff lines:

```yaml
      - uses: mhafizhan-creator/context-hygiene@v1
        with:
          sarif: context-hygiene.sarif

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: context-hygiene.sarif
          category: context-hygiene
```

`if: always()` matters: the scan exits non-zero when it finds something, and without it the upload step is skipped exactly when you need it.

Code scanning is free on public repositories. On private repositories it needs GitHub Advanced Security, so leave the `sarif` input empty there and rely on the comment and job summary instead.

---

## See it work

Do not take the description on faith — the demo repository holds real runs you can inspect:

- [**Pull request #2**](https://github.com/mhafizhan-creator/context-hygiene-demo/pull/2) — **red right now**, blocked on purpose, with the comment it posted
- [Pull request #1](https://github.com/mhafizhan-creator/context-hygiene-demo/pull/1) — blocked, then fixed, then green; its comment was rewritten to say **resolved** instead of being left as a stale alarm

The red-to-green transition on #1 is the whole product in one thread.

---

## Trust, stated as facts

A secret scanner asking for `pull-requests: write` should be able to account for itself:

- **Standard library only.** `action/scan.py` imports `bisect`, `json`, `math`, `os`, `re`, `sys`, `urllib`. No pip install, no Docker, no third-party package.
- **One outbound host.** `api.github.com`, using your workflow's own `GITHUB_TOKEN`. No telemetry, no licence check, no vendor database, no signup.
- **Two paths read, two written.** It reads the event payload GitHub already wrote, plus your optional `.context-hygiene.json`. It writes the job summary and the SARIF report. It never walks your repository and never modifies your checkout.
- **Never prints a secret.** Values up to 12 characters are masked completely; longer ones reveal at most 6 characters. Same masking in the comment and the job log.
- **Fails closed.** If it cannot see, it does not pass the pull request.
- **Runs on your runner.** Nothing is uploaded to us because there is no "us" — there is no server.

Full factual breakdown: [SECURITY.md](SECURITY.md). It is written to be checked against the source, including the limits.

---

## Honest limits

- **Regex, not entropy analysis.** It matches known credential shapes. A random string with no telling name passes.
- **Entropy is a heuristic, tuned for precision.** It fires above 4.5 bits per character on values of 20+ characters that mix letters and digits, and ignores pure hex (hashes are everywhere). Base64-encoded plaintext often lands around 4.2 and **will be missed**. That is deliberate — a noisy blocking check gets uninstalled.
- **Provider patterns are shapes, not validation.** It cannot tell a real `sk_live_…` from a fake one, which is why every finding is redacted and a human decides.
- **Defeatable by intent.** Assembling a value at runtime — `decrypt(...)`, `os.popen("echo x|base64 -d")`, a value fetched from a remote config — is invisible to anything that only reads a diff. Splitting a secret across string literals is caught; computing one is not.
- **Added lines only.** Historical exposure is a different problem, and this tool deliberately does not try to solve it.
- **Not a replacement for GitHub's native scanning.** Use both. This one's value is that it *fails a check*, which can block a merge.
- **Rotating is the fix.** A credential is compromised the moment it is pushed. Deleting the line is not remediation.

---

## Pricing

**Everything is free during the beta** — public and private repositories, all rules, unlimited scans, no card, no account, no expiry on repos where it is already installed.

The point of this phase is to find out whether the tool is worth paying for, and I would rather learn that from your results than from your wallet.

Planned paid plans are listed in [.github/marketplace.yml](.github/marketplace.yml). They cover the hosted dashboard — scan history, per-repo trends, org policy, team alerts. The scanner itself is MIT and will stay free to self-host.

> **Marketplace note:** GitHub Marketplace does not process payments for Actions on your behalf — paid Marketplace listings are billed by GitHub, not Stripe. This is listed as a **free action**; any future paid plan would be sold directly, not through Marketplace.

---

## Local run

```bash
GITHUB_TOKEN=*** GITHUB_REPOSITORY=owner/repo \
GITHUB_EVENT_PATH=./sample-event.json python action/scan.py
```

## Verify

```bash
pytest                    # canonical, needs pytest installed
python test_scanner.py    # same 100 checks, no dependencies
```

Both run the identical assertions: the checks execute at import time, so the two paths cannot drift apart.

---

## License

MIT — see [LICENSE](LICENSE).

---

*Built by Muhammad Hafizhan. Telecom and network engineer by day, building this because secrets keep reaching production.*
