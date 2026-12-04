# Security & privacy

A secret scanner asking for access to your pull requests should be able to
prove what it touches. This document is a factual description of the code in
`action/scan.py` — every claim below can be checked against that one file.

## The whole dependency list

```
json, os, re, sys, urllib.error, urllib.request
```

All Python standard library. There is no `requirements.txt`, no `pip install`,
no third-party package, no Docker image, and nothing is downloaded at runtime
except the `actions/setup-python` toolchain that GitHub hosts.

`urllib` is used for exactly one purpose: talking to the GitHub REST API.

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

The scanner opens exactly **one** file:

```
GITHUB_EVENT_PATH
```

That is the JSON event payload the Actions runner already wrote to disk. The
diff itself arrives in the HTTP response — the scanner does not walk your
working tree, does not read your config files, and does not write any file.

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

It **never prints it**. Matches are masked to the first four and last two
characters:

```
AKIA************LE (20 chars)
```

That output goes into the PR comment and the job log. The reasoning is simple:
a secret scanner that echoes secrets into a comment has created the breach it
was hired to prevent. Both the comment body and the `::error` annotations use
the same masked value.

## Limits, stated honestly

- **Regex, not entropy analysis.** It matches known credential *shapes*. A
  high-entropy random string with no recognisable key name will pass.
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
