# Context Hygiene

![test](https://github.com/mhafizhan-creator/context-hygiene/actions/workflows/test.yml/badge.svg)
![license](https://img.shields.io/badge/license-MIT-blue)

**[mhafizhan-creator.github.io/context-hygiene](https://mhafizhan-creator.github.io/context-hygiene/)** · [see a real blocked PR](https://github.com/mhafizhan-creator/context-hygiene-demo/pull/2)

A pull-request secret scanner that runs in GitHub Actions. No pip install, no Docker build, no 40-second startup — it reads the PR diff and finishes in about two seconds.

**What it does**

- Reads the files a pull request changes and scans **only the added lines**. It will not block you over a secret someone committed in 2019.
- Matches **18 credential families**: AWS access keys and secrets, GitHub tokens, Stripe (live and test), OpenAI, Anthropic, Slack, Google, SendGrid, Twilio, Mailgun, npm, PyPI, Azure storage, database URLs with an inline password, private key blocks and JWTs. Add the generic `password = "..."` rule and a high-entropy heuristic and it is **20 detectors** in one file.
- **Grades every finding** critical / high / medium / low, and fails the check only at or above a threshold you choose.
- Secrets split across string literals, written with `\u` escapes, or upper-cased to hide the prefix are reassembled before matching.
- **Redacts every match.** Short values are masked completely; longer ones show at most 6 characters. A secret scanner that echoes secrets into a PR comment is a liability, not a product.
- **Reports what it could not see.** Files GitHub refuses to diff (binary, generated, very large) are named in the comment and job summary as unreviewed. It does not pretend they were clean.
- **Stays silent when clean.** No findings means no comment — and any previous findings comment is updated to "resolved" instead of left as a stale alarm.
- **Fails closed.** If it cannot fetch, parse or see, the check goes red. A scanner that cannot see must not pass a pull request.
- Posts one markdown comment with file, line, rule and a fix procedure, and always writes the same report to the job summary (which works on fork pull requests, where commenting does not).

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
      - uses: actions/checkout@v5
      - uses: mhafizhan-creator/context-hygiene@v1
```

That is the whole installation. No API key, no account.

### Pin to a commit, not to `@v1`

`@v1` is a tag, and tags can move. If you want to be certain that a future
update cannot change what runs in your repository, pin the action to the exact
commit:

```yaml
      - uses: mhafizhan-creator/context-hygiene@<full-commit-sha>
```

Get the current one with `git ls-remote https://github.com/mhafizhan-creator/context-hygiene refs/tags/v1` — pin the hash it prints, not a shortened copy.

You lose automatic updates in exchange for knowing precisely what runs. For a
security gate, that trade is usually worth making.

### Configuration (optional)

Copy [`examples/.context-hygiene.json`](examples/.context-hygiene.json) to your
repository root to suppress a known false positive or skip vendored code:

```json
{ "allow": ["^tests/fixtures/"], "skip_files": ["^vendor/"] }
```

Both keys are regular expressions matched against the changed file's path. A
missing or invalid config is not an error — a broken config should never
silence the scanner. Full details: [`examples/config-explained.md`](examples/config-explained.md).

### Choosing what blocks a merge

Every finding is graded. `fail-on-severity` decides where the line is:

```yaml
      - uses: mhafizhan-creator/context-hygiene@v1
        with:
          fail-on-severity: high    # critical + high block; medium and low are reported only
```

| Severity | Rules |
|---|---|
| **critical** | AWS keys, GitHub tokens, Stripe live, OpenAI, Anthropic, Azure storage, database URLs, private key blocks |
| **high** | Slack, Google, SendGrid, Twilio, Mailgun, npm, PyPI |
| **medium** | hardcoded `password`/`token` assignments, JWTs, high-entropy strings |
| **low** | Stripe test keys |

Default is `low` — everything blocks. Findings below the threshold still appear
in the comment, the job summary and SARIF; they just do not fail the check.

## Code scanning (SARIF)

The action writes `context-hygiene.sarif`. Upload it and findings appear in the
repository's **Security → Code scanning** tab, annotated on the exact diff lines,
instead of only as a bot comment:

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

`if: always()` matters: the scan exits non-zero when it finds something, and
without it the upload step is skipped exactly when you need it.

Code scanning is free on public repositories. On private repositories it needs
GitHub Advanced Security, so leave the `sarif` input empty there and rely on the
comment and job summary instead.

## See it work

Do not take the description on faith — the demo repository holds real runs you can inspect:

- [**Pull request #2**](https://github.com/mhafizhan-creator/context-hygiene-demo/pull/2) — **red right now**, blocked on purpose, with the comment it posted
- [Pull request #1](https://github.com/mhafizhan-creator/context-hygiene-demo/pull/1) — blocked, then fixed, then green; its comment was rewritten to say **resolved** instead of being left as a stale alarm

The red-to-green transition on #1 is the whole product in one thread.

## Trust

A secret scanner asking for `pull-requests: write` should be able to account for itself.

- **Standard library only.** `action/scan.py` imports `bisect`, `json`, `math`, `os`, `re`, `sys`, `urllib`. No pip install, no Docker, no third-party package.
- **One outbound host.** `api.github.com`, using your workflow's own `GITHUB_TOKEN`. No telemetry, no licence check, no vendor database, no signup.
- **Two paths read, two written.** It reads the event payload GitHub already wrote, plus your optional `.context-hygiene.json`. It writes the job summary and the SARIF report. It never walks your repository and never modifies your checkout.
- **Never prints a secret.** Values up to 12 characters are masked completely; longer ones reveal at most 6 characters. Same masking in the comment and the job log.
- **Fails closed.** If it cannot see, it does not pass the pull request.
- **Runs on your runner.** Nothing is uploaded to us because there is no "us" — there is no server.

Full factual breakdown: [SECURITY.md](SECURITY.md). It is written to be checked against the source, including the limits.

## Honest limits

- **Entropy is a heuristic, tuned for precision.** It fires above 4.5 bits per character on values of 20+ characters that mix letters and digits, and ignores pure hex (hashes are everywhere). Base64-encoded plaintext often lands around 4.2 and **will be missed**. That is deliberate — a noisy blocking check gets uninstalled.
- **Provider patterns are shapes, not validation.** It cannot tell a real `sk_live_…` from a fake one, which is why every finding is redacted and a human decides.
- **Defeatable by intent.** Assembling a value at runtime — `decrypt(...)`, `os.popen("echo x|base64 -d")`, a value fetched from a remote config — is invisible to anything that only reads a diff. Splitting a secret across string literals is caught; computing one is not.
- **Added lines only.** Historical exposure is a different problem, and this tool deliberately does not try to solve it.
- **Some files cannot be read.** When GitHub omits a diff, the file is named as unreviewed rather than silently passed — but it is still not read.
- **Not a replacement for GitHub's native scanning.** Use both. This one's value is that it *fails a check*, which can block a merge.
- **Rotating is the fix.** A credential is compromised the moment it is pushed. Deleting the line is not remediation.

## Pricing

**Everything is free during the beta** — public and private repositories, all rules, unlimited scans, no card, no account, no expiry on repos you have already installed it in. The point of this phase is to find out whether the tool is worth paying for, and I would rather learn that from your results than from your wallet.

Planned paid plans are listed in [.github/marketplace.yml](.github/marketplace.yml). They will add the hosted dashboard — scan history, per-repo trends, org policy, team alerts. The scanner itself is MIT and will stay free to self-host.

> **Marketplace note:** GitHub Marketplace does not process payments for Actions on your behalf — paid Marketplace listings are billed by GitHub, not Stripe. This is listed as a **free action**; any future paid plan would be sold directly, not through Marketplace.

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

Both run the identical assertions: the checks execute at import time, so the two
paths cannot drift apart.

## License

MIT — see [LICENSE](LICENSE).
