# Context Hygiene

**[mhafizhan-creator.github.io/context-hygiene](https://mhafizhan-creator.github.io/context-hygiene/)** · [see a real blocked PR](https://github.com/mhafizhan-creator/context-hygiene-demo/pull/1)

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

## See it work

Do not take the description on faith — the demo repository has a **real failed run** you can inspect:

- [Blocked pull request](https://github.com/mhafizhan-creator/context-hygiene-demo/pull/1) — the check is red, the merge is blocked
- [The comment it posted](https://github.com/mhafizhan-creator/context-hygiene-demo/pull/1#issuecomment) — redacted findings and the fix procedure

## Trust

A secret scanner asking for `pull-requests: write` should be able to account for itself.

- **One file, standard library only.** `action/scan.py` imports `json`, `os`, `re`, `sys`, `urllib`. No pip install, no Docker, no third-party package.
- **One outbound host.** `api.github.com`, using your workflow's own `GITHUB_TOKEN`. No telemetry, no licence check, no vendor database, no signup.
- **Never prints a secret.** Findings are masked to `AKIA************LE (20 chars)` in both the comment and the job log.
- **Runs on your runner.** Nothing is uploaded to us because there is no "us" — there is no server.

Full factual breakdown: [SECURITY.md](SECURITY.md). It is written to be checked against the source, including the limits.

## Pricing

**Everything is free during the beta** — public and private repositories, all rules, unlimited scans, no card, no account, no expiry on repos you have already installed it in. The point of this phase is to find out whether the tool is worth paying for, and I would rather learn that from your results than from your wallet.

Planned paid plans are listed in [.github/marketplace.yml](.github/marketplace.yml). They will add the hosted dashboard — scan history, per-repo trends, org policy, team alerts. The scanner itself is MIT and will stay free to self-host.

> **Marketplace note:** GitHub Marketplace does not process payments for Actions on your behalf — paid Marketplace listings are billed by GitHub, not Stripe. This is listed as a **free action**; any future paid plan would be sold directly, not through Marketplace.

## Local run

```bash
GITHUB_TOKEN=*** GITHUB_REPOSITORY=owner/repo \
GITHUB_EVENT_PATH=./sample-event.json python action/scan.py
```

## License

MIT — see [LICENSE](LICENSE).
