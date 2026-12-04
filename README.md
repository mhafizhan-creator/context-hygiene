# Context Hygiene

A pull-request secret scanner that runs in GitHub Actions. No pip install, no Docker build, no 40-second startup — it reads the PR diff and finishes in about two seconds.

**What it does**

- Reads the files a pull request changes and scans **only the added lines**. It will not block you over a secret someone committed in 2019.
- Matches AWS keys, GitHub tokens, Stripe keys, Slack tokens, Google API keys, private key blocks, JWTs and generic `password = "..."` assignments.
- **Redacts every match.** The scanner prints `AKIA****2 chars` — a secret scanner that echoes secrets into a PR comment is a liability, not a product.
- Posts one markdown comment with file, line, rule and a fix procedure. Re-running updates that same comment instead of spamming the thread.
- **Fails the check** when it finds something, so the merge button is blocked until it is fixed.

## Install

Add this file to your repo at `.github/workflows/secret-scan.yml`:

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
      - uses: actions/checkout@v4
      - uses: mhafizhan-creator/context-hygiene@v1
```

That is the whole installation. No API key, no account.

## Pricing

The action itself is MIT-licensed and free to run — it is your CPU on GitHub's runners, there is nothing for us to meter.

Paid plans add the hosted dashboard: scan history, per-repo trends, policy config and team alerts.

- **Free** — RM 0/mo. Public repositories, all rules, unlimited scans.
- **Starter** — RM 5/mo. 3 private repos, 30-day history, email alerts.
- **Pro** — RM 25/mo. 10 private repos, 12-month history, Slack alerts, custom rule packs.
- **Team** — RM 50/mo. Unlimited repos, SSO, org-wide policy, audit export.

Billing is handled by Stripe Checkout in Malaysian Ringgit (MYR).

> **Marketplace note:** GitHub Marketplace does not process payments for Actions on your behalf — paid Marketplace listings are billed by GitHub, not Stripe. This repo is therefore listed as a **free action**; paid plans are sold directly through Stripe links on the dashboard. Do not list a paid plan in `marketplace.yml` expecting Stripe to collect it.

## Local run

```bash
GITHUB_TOKEN=*** GITHUB_REPOSITORY=owner/repo \
GITHUB_EVENT_PATH=./sample-event.json python action/scan.py
```

## License

MIT — see [LICENSE](LICENSE).
