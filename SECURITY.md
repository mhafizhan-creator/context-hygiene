# Security & privacy

A secret scanner asking for access to your pull requests should be able to
prove what it touches. This document is a factual description of the code in
`action/scan.py` — every claim below can be checked against that one file.

## The whole dependency list

```
bisect, json, math, os, re, sys, urllib.error, urllib.request
```

All Python standard library. There is no `requirements.txt`, no `pip install`,
no third-party package, no Docker image, and nothing is downloaded at runtime
except the `actions/setup-python` toolchain that GitHub hosts.

`bisect` is used for line-number arithmetic when reassembling string literals;
`math` for the entropy calculation. `urllib` is used for exactly one purpose:
talking to the GitHub REST API.

## Outbound network

There is **one** destination:

```
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
```

`GITHUB_API_URL` is set by the GitHub Actions runner itself. On github.com it
is `https://api.github.com`. The scanner never contacts any other host — no
analytics endpoint, no licence server, no "phone home", no update check.

The only calls made are:

| Method | Endpoint | Why |
|---|---|---|
| `GET` | `/repos/{owner}/{repo}/pulls/{n}/files` | read the diff of the pull request being scanned |
| `GET` | `/repos/{owner}/{repo}/issues/{n}/comments` | find our previous comment, to update it instead of duplicating |
| `POST` | `/repos/{owner}/{repo}/issues/{n}/comments` | post the findings report |
| `PATCH` | `/repos/{owner}/{repo}/issues/comments/{id}` | update that report on a re-run |

All authenticated with the workflow's own `GITHUB_TOKEN`. There is no account,
no API key, no signup, and no vendor-side database. Nothing about your
repository is transmitted anywhere except to GitHub, by GitHub, on your runner.

## Filesystem

The scanner reads **two** paths and writes **two**.

| Path | Mode | Why |
|---|---|---|
| `GITHUB_EVENT_PATH` | read | the JSON event payload the Actions runner already wrote to disk |
| `.context-hygiene.json` | read (optional) | your own allow/skip configuration, if you added one |
| `$GITHUB_STEP_SUMMARY` | append | the report, so a fork PR still gets one |
| `context-hygiene.sarif` | write | the SARIF report for code scanning; configurable, and skipped when set empty |

The diff itself arrives in the HTTP response. The scanner does **not** walk your
working tree, does not read your source files, and never modifies your checkout.
Both writes are artefacts GitHub or the consumer workflow asked for: the job
summary, and the SARIF file name you configured.

If `.context-hygiene.json` is absent, malformed, or contains an invalid regular
expression, the scanner continues with that pattern ignored and says so in the
log. A broken config cannot silence it.

## Fails closed

Every path where the scanner cannot do its job returns exit code 1 — a missing
event payload, an unusable token, a failed API call, a payload with no pull
request number. There is no code path where a scan that could not run is
reported as passing.

The `fail-on-error` input (default `true`) exists so a team can opt out for
their own reasons. The default is deliberately not that.

## Capabilities it does not have

Verified by absence in `action/scan.py`:

- no `subprocess` — it never shells out
- no `eval` / `exec` / `__import__` — no dynamic code execution
- no `pickle` — no deserialisation of untrusted data
- no `socket` — the only network path is `urllib.request`
- no writing, no deleting, no git commands

## Permissions requested

The example workflow asks for the minimum that works:

```yaml
permissions:
  contents: read        # read the pull request diff
  pull-requests: write  # post the findings comment
```

If you drop `pull-requests: write`, the scan still runs and still fails the
check — it just cannot leave a comment. That is a safe degraded mode.

## What it does with a secret it finds

It **never prints it**. Masking scales with the length of the value, because
revealing six of nine characters is not redaction:

| Value length | Shown |
|---|---|
| 12 or fewer | nothing — `********* (9 chars)` |
| 13–19 | first 2 characters |
| 20 or more | first 4 and last 2 |

```
AKIA************LE (20 chars)
```

That output goes into the PR comment, the job log and the job summary. The
reasoning is simple: a secret scanner that echoes secrets into a comment has
created the breach it was hired to prevent.

The masked form is all you ever see. There is no verbose mode, no debug flag
and no environment variable that prints a match in full.

## Limits, stated honestly

- **Regex, not entropy analysis.** It matches known credential *shapes*. A
  high-entropy random string with no recognisable key name will pass.
- **Literal obfuscation is partly covered.** A secret split across string
  literals, written with `\uXXXX` escapes, or upper-cased to hide the prefix, is
  reassembled before matching. A secret *computed* at runtime — `decrypt(...)`,
  `os.popen("echo x|base64 -d")`, a value read from a remote config — is
  invisible to anything that only reads a diff.
- **Files without a diff are not read.** Binary, generated and very large files
  have no patch for the scanner to work from. They are named in the report as
  unreviewed rather than silently passed, but they are still not read.
- **Added lines only.** It intentionally does not fail a PR for a secret that
  already existed on the base branch — that would block every pull request in a
  legacy repository on day one. Historical exposure is a different job.
- **Not a replacement for GitHub's native secret scanning**, which is free for
  public repositories and catches provider-verified patterns. Use both. This
  tool's value is that it fails the *check*, which can be made a required
  status check to block the merge.
- **A leaked secret is compromised the moment it is pushed.** The scanner tells
  you to rotate. Rotating is the fix; deleting the line is not.

## Reporting a problem

Open an issue. If you believe you have found a vulnerability in the scanner
itself, say so in the issue title and do not include a working exploit against
a third party.
