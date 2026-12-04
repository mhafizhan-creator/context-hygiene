#!/usr/bin/env python3
"""
Context Hygiene — pull-request secret scanner.

Stdlib only. No pip install, no build step, ~2s runtime.

Reads the PR's changed files from the GitHub API, scans ONLY the added lines
(nobody wants to be blocked by a secret committed in 2019), redacts every
match so the scanner itself never leaks the secret into the PR comment, then
posts (or updates) a single markdown comment on the PR.

Exit code 1 when findings exist -> the required check fails -> merge blocked.
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request

MARKER = "<!-- context-hygiene:v1 -->"
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")

# (name, regex, capture group holding the secret)
RULES = [
    ("AWS Access Key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), 0),
    ("AWS Secret Access Key", re.compile(r"(?i)aws_?secret_?access_?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"), 1),
    ("GitHub Token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b"), 1),
    ("Stripe Secret Key", re.compile(r"\b(sk_(?:live|test)_[A-Za-z0-9]{24,})\b"), 1),
    ("Slack Token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b"), 1),
    ("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"), 1),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"), 0),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), 0),
    ("Hardcoded Credential", re.compile(
        r"(?i)[A-Za-z0-9_]*(?:api[_-]?key|apikey|secret|password|passwd|token|credential)"
        r"[A-Za-z0-9_]*\s*[:=]\s*['\"]?([A-Za-z0-9_\-/+.!#$%^&*@~?]{12,})"), 1),
]

# Values that look like secrets but are placeholders / test fixtures.
ALLOW = re.compile(
    r"(?i)^(?:\$\{?[A-Z_]+\}?|<[^>]+>|x{4,}|\*{3,}|changeme|placeholder|example|dummy|"
    r"sample|redacted|your[_-]?\w*|todo|none|null|true|false|test[_-]?\w*)$"
)
SKIP_EXT = (".md", ".txt", ".rst", ".lock", ".min.js", ".map", ".svg", ".png", ".jpg", ".gif")


def api(method, path, payload=None, token=None):
    """Call the GitHub REST API. Returns (status, parsed_json_or_None)."""
    url = path if path.startswith("http") else f"{API}{path}"
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", "context-hygiene/1.0")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read().decode() or "{}"
            return r.status, json.loads(body)
    except urllib.error.HTTPError as e:
        return e.code, {"message": e.read().decode()[:300]}
    except Exception as e:  # network wobble should not fail the build silently
        return 0, {"message": str(e)}


def redact(value):
    """Never echo the secret we found. That would be our own bug."""
    v = value.strip()
    if len(v) <= 8:
        return "*" * len(v)
    return f"{v[:4]}{'*' * min(len(v) - 6, 12)}{v[-2:]} ({len(v)} chars)"


def is_allowlisted(value):
    v = value.strip().strip("'\"")
    if not v or v.lower() in {"password", "secret", "token", "credential"}:
        return True
    # Code, not a literal: password = os.environ.get("X") / getpass() / str(...)
    if "(" in v or ")" in v:
        return True
    if v.lower().startswith(("os.", "sys.", "process.", "env.", "settings.", "config.")):
        return True
    return bool(ALLOW.match(v))


def scan_patch(filename, patch):
    """Return findings for the ADDED lines of one file's unified diff."""
    if filename.endswith(SKIP_EXT):
        return []
    findings = []
    new_line = 0
    for raw in patch.splitlines():
        if raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            new_line = int(m.group(1)) if m else 0
            continue
        if raw.startswith("+++") or raw.startswith("---"):
            continue
        if raw.startswith("+"):
            text = raw[1:]
            hits = []
            for name, rx, grp in RULES:
                for m in rx.finditer(text):
                    value = m.group(grp) if grp else m.group(0)
                    if is_allowlisted(value):
                        continue
                    hits.append({
                        "file": filename,
                        "line": new_line,
                        "rule": name,
                        "preview": redact(value),
                    })
            # One finding per line: a specific rule (AWS/Stripe/...) beats the
            # generic catch-all, otherwise every AWS key reports twice.
            if len(hits) > 1:
                specific = [h for h in hits if h["rule"] != "Hardcoded Credential"]
                if specific:
                    hits = specific[:1]
            findings.extend(hits[:1])
            new_line += 1
        elif raw.startswith("-"):
            continue
        else:
            new_line += 1
    return findings


def build_comment(findings, pr_url):
    lines = [MARKER, "## 🔍 Context Hygiene: potential secrets detected", ""]
    if not findings:
        lines.append("No hardcoded credentials found in the added lines of this pull request.")
        lines.append("")
        lines.append("<sub>Context Hygiene · stdlib-only scanner</sub>")
        return "\n".join(lines)

    lines.append(f"Found **{len(findings)}** possible secret(s) in the lines this PR adds.")
    lines.append("")
    lines.append("| File | Line | Rule | Preview (redacted) |")
    lines.append("|---|---|---|---|")
    for f in findings[:50]:
        lines.append(f"| `{f['file']}` | {f['line']} | {f['rule']} | `{f['preview']}` |")
    if len(findings) > 50:
        lines.append(f"| … | | | and {len(findings) - 50} more |")
    lines.append("")
    lines.append("### How to fix")
    lines.append("1. **Revoke the credential now.** It is in the git history the moment this PR was pushed.")
    lines.append("2. Move the value to a repository secret: `Settings → Secrets and variables → Actions`.")
    lines.append("3. Reference it in code as an environment variable, never a literal.")
    lines.append("4. If the file was committed by mistake, remove it from the index and rotate again.")
    lines.append("")
    lines.append("> Values above are truncated on purpose. This scanner never prints a secret in full.")
    lines.append("")
    lines.append("<sub>Context Hygiene · blocking check · re-run after fixing to clear</sub>")
    return "\n".join(lines)


def upsert_comment(repo, number, body, token):
    """Update our previous comment if present, else create one."""
    status, comments = api("GET", f"/repos/{repo}/issues/{number}/comments?per_page=100", token=token)
    if status == 200 and isinstance(comments, list):
        for c in comments:
            if MARKER in (c.get("body") or ""):
                s, _ = api("PATCH", f"/repos/{repo}/issues/comments/{c['id']}", {"body": body}, token)
                return s in (200, 201)
    s, _ = api("POST", f"/repos/{repo}/issues/{number}/comments", {"body": body}, token)
    return s in (200, 201)


def main():
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("INPUT_TOKEN")
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    repo = os.environ.get("GITHUB_REPOSITORY")
    fail_on_findings = os.environ.get("INPUT_FAIL_ON_FINDINGS", "true").lower() != "false"

    if not event_path or not os.path.exists(event_path):
        print("::error::No GITHUB_EVENT_PATH — this action must run on a pull_request event.")
        return 0

    with open(event_path, encoding="utf-8") as fh:
        event = json.load(fh)

    pr = event.get("pull_request") or {}
    number = pr.get("number") or event.get("number")
    if not number:
        print("::notice::No pull request in event payload — nothing to scan.")
        return 0
    if not repo:
        repo = (event.get("repository") or {}).get("full_name", "")
    if not repo or not token:
        print("::error::GITHUB_REPOSITORY and GITHUB_TOKEN are required.")
        return 0

    status, files = api("GET", f"/repos/{repo}/pulls/{number}/files?per_page=100", token=token)
    if status != 200 or not isinstance(files, list):
        print(f"::error::Could not list PR files (HTTP {status}): {files.get('message')}")
        return 0

    findings = []
    for f in files:
        patch = f.get("patch")
        if patch:
            findings.extend(scan_patch(f.get("filename", "?"), patch))

    body = build_comment(findings, pr.get("html_url", ""))
    posted = upsert_comment(repo, number, body, token)
    print(f"Scanned {len(files)} changed file(s) -> {len(findings)} finding(s). Comment {'updated' if posted else 'FAILED'}.")

    for f in findings:
        print(f"::error file={f['file']},line={f['line']}::{f['rule']} — {f['preview']}")

    if findings and fail_on_findings:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
