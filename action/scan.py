#!/usr/bin/env python3
"""
Context Hygiene — pull-request secret scanner.

Stdlib only. No pip install, no build step, ~2s runtime.

Reads the PR's changed files from the GitHub API, scans ONLY the added lines
(nobody wants to be blocked by a secret committed in 2019), redacts every
match so the scanner itself never leaks the secret into the PR comment, then
posts (or updates) a single markdown comment on the PR.

Fails CLOSED. If it cannot fetch, cannot parse, or cannot see a file, it says
so and the check goes red. A scanner that cannot see must not report that
there is nothing to see.

Emits SARIF so GitHub code scanning can render the findings natively.

Exit code 1 when a finding is at or above the failure threshold -> merge blocked.
"""
import bisect
import json
import math
import os
import re
import sys
import urllib.error
import urllib.request

MARKER = "<!-- context-hygiene:v1 -->"
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
CONFIG_FILE = ".context-hygiene.json"
VERSION = "1.2.0"
HOMEPAGE = "https://github.com/mhafizhan-creator/context-hygiene"

GENERIC = "Hardcoded Credential"
ENTROPY = "High-Entropy String"

# Severity, worst last. Used for the report column and the failure threshold.
SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEVERITY_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "⬜"}

# (name, severity, regex, capture group holding the secret)
#
# Rules that match a credential shape anywhere in the text. These also run over
# reassembled string literals, so a key split across two literals still matches
# once the fragments are joined. Boundaries use a lookbehind rather than \b,
# because a split secret joins with no word boundary between its fragments.
# Order matters: when two rules match the same value, the first one wins.
PATTERN_RULES = [
    ("AWS Access Key ID", "critical",
     re.compile(r"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[0-9A-Z]{16}"), 0),
    ("AWS Secret Access Key", "critical",
     re.compile(r"(?i)aws_?secret_?access_?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"), 1),
    ("GitHub Token", "critical",
     re.compile(r"(?<![A-Za-z0-9_])(gh[pousr]_[A-Za-z0-9]{36,})"), 1),
    ("Stripe Live Key", "critical",
     re.compile(r"(?<![A-Za-z0-9_])(sk_live_[A-Za-z0-9]{24,})"), 1),
    ("Anthropic API Key", "critical",
     re.compile(r"(?<![A-Za-z0-9_])(sk-ant-[A-Za-z0-9_-]{20,})"), 1),
    ("OpenAI API Key", "critical",
     re.compile(r"(?<![A-Za-z0-9_])(sk-(?!ant-|live_|test_)[A-Za-z0-9_-]{32,})"), 1),
    ("Database URL with Password", "critical",
     re.compile(r"(?<![A-Za-z0-9_])"
                r"((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://"
                r"[^\s:@/]{1,64}:[^\s@/]{6,}@[^\s/]{4,})"), 1),
    ("Azure Storage Account Key", "critical",
     re.compile(r"(?i)\bAccountKey\s*=\s*([A-Za-z0-9+/=]{40,})"), 1),
    ("Private Key Block", "critical",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"), 0),
    ("Slack Token", "high",
     re.compile(r"(?<![A-Za-z0-9_])(xox[baprs]-[A-Za-z0-9-]{10,})"), 1),
    ("Google API Key", "high",
     re.compile(r"(?<![A-Za-z0-9_])(AIza[0-9A-Za-z\-_]{35})"), 1),
    ("SendGrid API Key", "high",
     re.compile(r"(?<![A-Za-z0-9_])(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})"), 1),
    ("Twilio API Key", "high",
     re.compile(r"(?<![A-Za-z0-9])(SK[0-9a-fA-F]{32})(?![0-9a-fA-F])"), 1),
    ("Mailgun API Key", "high",
     re.compile(r"(?<![A-Za-z0-9_-])(key-[0-9a-zA-Z]{32})(?![0-9a-zA-Z])"), 1),
    ("npm Token", "high",
     re.compile(r"(?<![A-Za-z0-9_])(npm_[A-Za-z0-9]{36})"), 1),
    ("PyPI Token", "high",
     re.compile(r"(?<![A-Za-z0-9_])(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})"), 1),
    ("JSON Web Token", "medium",
     re.compile(r"(?<![A-Za-z0-9_])(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"), 1),
    ("Stripe Test Key", "low",
     re.compile(r"(?<![A-Za-z0-9_])(sk_test_[A-Za-z0-9]{24,})"), 1),
]

# Needs identifier context, so it runs per line and NOT over reassembled literals.
# The value charset excludes quotes and newlines only, so passwords containing
# spaces or parentheses are still matched.
GENERIC_RULE = (GENERIC, "medium", re.compile(
    r"(?i)[A-Za-z0-9_]*(?:api[_-]?key|apikey|secret|password|passwd|token|credential)"
    r"[A-Za-z0-9_]*\s*[:=]\s*['\"]?([^'\"\n\r]{12,})"), 1)

# Entropy heuristic: a long random-looking literal. Requires both a letter and a
# digit, and rejects pure hex, because hashes are ordinary in source code.
# 4.5 bits/char is deliberately strict: base64-encoded plaintext often lands
# around 4.2 and will NOT be caught. Precision beats noise for a blocking check.
ENTROPY_MIN_LEN = 20
ENTROPY_MIN_BITS = 4.5
ENTROPY_CHARSET = re.compile(r"^[A-Za-z0-9+/=_.\-]+$")
PURE_HEX = re.compile(r"^[0-9a-fA-F]+$")

# Values that look like secrets but are placeholders / test fixtures / references.
ALLOW = re.compile(
    r"(?i)^(?:<[^>]+>|x{4,}|\*{3,}|changeme|placeholder|example|dummy|"
    r"sample|redacted|your[_-]?\w*|todo|none|null|true|false|test[_-]?\w*)$"
)
ALLOW_VAR = re.compile(
    r"^(?:\$\{\s*[A-Za-z_][\w.-]*\s*\}"       # ${VAR} and ${ VAR }
    r"|\$\{\{\s*[A-Za-z_][\w.-]*\s*\}\}"      # ${{ VAR }} incl. inputs.github-token
    r"|\{\{\s*[A-Za-z_][\w.-]*\s*\}\}"        # {{ VAR }}
    r"|\$[A-Za-z_][\w.-]*"                    # $VAR
    r"|%[A-Za-z_][\w.-]*%)$"                  # %VAR%
)
# Code, not a literal: password = os.environ.get("X") / getpass() / str(...)
CODEY = re.compile(r"^\s*(?:[A-Za-z_][\w.]*\s*\(|os\.|sys\.|process\.|settings\.|config\.|env\.)")

SKIP_EXT = (
    ".lock", ".min.js", ".min.css", ".map", ".svg", ".png", ".jpg", ".jpeg", ".gif",
    ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar", ".7z", ".woff", ".woff2", ".ttf",
    ".eot", ".mp4", ".mp3", ".wav", ".db", ".sqlite", ".pyc", ".so", ".dll", ".exe",
)


def compile_patterns(names):
    out = []
    for n in names:
        try:
            out.append(re.compile(str(n)))
        except re.error:
            print(f"::warning::Ignoring invalid config pattern: {n!r}")
    return out


def load_config():
    """Read `.context-hygiene.json` from the checkout, if the repo has one.

    {
      "allow":      ["^tests/fixtures/"],   // regex on file path -> finding dropped
      "skip_files": ["^vendor/"]            // regex on file path -> file not scanned
    }
    """
    cfg = {"allow": [], "skip_files": [], "path": None}
    path = os.environ.get("INPUT_CONFIG") or CONFIG_FILE
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return cfg
    if not isinstance(data, dict):
        return cfg
    cfg["path"] = path
    cfg["allow"] = compile_patterns(data.get("allow") or [])
    cfg["skip_files"] = compile_patterns(data.get("skip_files") or [])
    return cfg


def api(method, path, payload=None, token=None):
    """Call the GitHub REST API. Returns (status, parsed_json_or_None)."""
    url = path if path.startswith("http") else f"{API}{path}"
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("X-GitHub-Api-Version", "2022-11-28")
    req.add_header("User-Agent", f"context-hygiene/{VERSION}")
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
    except Exception as e:
        return 0, {"message": str(e)}


def redact(value):
    """Never echo the secret we found. That would be our own bug.

    Short values are fully masked: revealing 6 of 9 characters is not redaction.
    """
    v = value.strip()
    n = len(v)
    if n <= 12:
        return f"{'*' * n} ({n} chars)"
    if n < 20:
        return f"{v[:2]}{'*' * (n - 2)} ({n} chars)"
    return f"{v[:4]}{'*' * min(n - 6, 12)}{v[-2:]} ({n} chars)"


def is_allowlisted(value):
    v = value.strip().strip("'\"")
    if not v or v.lower() in {"password", "secret", "token", "credential", "api_key", "apikey"}:
        return True
    if ALLOW_VAR.match(v):
        return True
    if CODEY.match(v):
        return True
    return bool(ALLOW.match(v))


def unescape(text):
    r"""Decode \uXXXX / \xNN escapes so obfuscated literals are still matched."""
    if "\\" not in text:
        return text
    try:
        return text.encode("utf-8", "surrogatepass").decode("unicode_escape")
    except Exception:
        return text


def strip_comment(text):
    """Remove a trailing comment, ignoring markers inside string literals."""
    out = []
    quote = None
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\":
                out.append(ch)
                i += 1
                if i < n:
                    out.append(text[i])
                    i += 1
                continue
            if ch == quote:
                quote = None
            out.append(ch)
            i += 1
            continue
        if ch in "\"'":
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "#" or text.startswith("//", i) or text.startswith("/*", i) or text.startswith("<!--", i):
            break
        out.append(ch)
        i += 1
    return "".join(out)


STRING_LITERAL = re.compile(r"""(?P<q>['"])(?P<body>(?:\\.|(?!(?P=q)).)*)(?P=q)""")


def shannon(value):
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def looks_random(value):
    """Cheap guard against flagging ordinary source strings."""
    if len(value) < ENTROPY_MIN_LEN or not ENTROPY_CHARSET.match(value):
        return False
    if PURE_HEX.match(value):
        return False                      # hashes, commit shas, digests
    if not (re.search(r"[0-9]", value) and re.search(r"[A-Za-z]", value)):
        return False                      # needs both, or it is just a word
    return shannon(value) >= ENTROPY_MIN_BITS


def literal_map(added):
    """Concatenate every string literal on the added lines, keeping a map back
    to source line numbers so a split literal is attributed to where it starts."""
    bodies, offsets, lines = [], [], []
    pos = 0
    for line_no, text in added:
        for m in STRING_LITERAL.finditer(text):
            body = m.group("body")
            bodies.append(body)
            offsets.append(pos)
            lines.append(line_no)
            pos += len(body)
    return "".join(bodies), offsets, lines


def line_at(offsets, lines, pos):
    if not offsets:
        return 0
    i = bisect.bisect_right(offsets, pos) - 1
    return lines[i] if i >= 0 else lines[0]


def mk(filename, line, rule, value, severity):
    return {
        "file": filename,
        "line": line,
        "rule": rule,
        "severity": severity,
        "preview": redact(value),
    }


def scan_line(filename, line_no, text, generic=True, normalized=False):
    """Run every rule against one added line.

    `generic=False` for normalised (uppercased/decoded) variants of the line:
    the catch-all rule would otherwise report a value that does not literally
    exist in the file. `normalized=True` additionally skips case-insensitive
    rules, which would match the same secret again and report a casing that was
    never in the source.
    """
    hits = []
    for name, severity, rx, grp in PATTERN_RULES:
        if normalized and (rx.flags & re.IGNORECASE):
            continue
        for m in rx.finditer(text):
            value = m.group(grp) if grp else m.group(0)
            if is_allowlisted(value):
                continue
            hits.append(mk(filename, line_no, name, value, severity))

    if not generic:
        return hits

    name, severity, rx, grp = GENERIC_RULE
    code = strip_comment(text)
    for m in rx.finditer(code):
        value = m.group(grp)
        if is_allowlisted(value):
            continue
        hits.append(mk(filename, line_no, name, value, severity))

    for m in STRING_LITERAL.finditer(code):
        value = m.group("body")
        if is_allowlisted(value) or not looks_random(value):
            continue
        hits.append(mk(filename, line_no, ENTROPY, value, "medium"))
    return hits


def scan_joined(filename, offsets, lines, joined, normalized=False):
    """Run the shape rules over reassembled string literals."""
    if not joined:
        return []
    hits = []
    for name, severity, rx, grp in PATTERN_RULES:
        if normalized and (rx.flags & re.IGNORECASE):
            continue
        for m in rx.finditer(joined):
            value = m.group(grp) if grp else m.group(0)
            if is_allowlisted(value):
                continue
            start = m.start(grp) if grp else m.start()
            hits.append(mk(filename, line_at(offsets, lines, start), name, value, severity))
    return hits


def dedupe(findings):
    """One finding per (file, line, value). A specific rule beats a heuristic.

    The key is case-insensitive so a normalised variant cannot report the same
    value twice under a casing that is not in the file.
    """
    weak = (GENERIC, ENTROPY)
    best = {}
    for h in findings:
        key = (h["file"], h["line"], h["preview"].lower())
        cur = best.get(key)
        if cur is None or (cur["rule"] in weak and h["rule"] not in weak):
            best[key] = h
    return sorted(best.values(), key=lambda h: (h["file"], h["line"], h["rule"]))


def scan_patch(filename, patch):
    """Return findings for the ADDED lines of one file's unified diff."""
    if filename.lower().endswith(SKIP_EXT):
        return []
    findings = []
    added = []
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
            added.append((new_line, text))
            findings.extend(scan_line(filename, new_line, text))
            dec = unescape(text)
            if dec != text:
                findings.extend(scan_line(filename, new_line, dec, generic=False))
            up = text.upper()
            if up != text:
                findings.extend(scan_line(filename, new_line, up, generic=False, normalized=True))
            new_line += 1
        elif raw.startswith("-"):
            continue
        else:
            new_line += 1

    joined, offsets, lines = literal_map(added)
    if joined:
        findings.extend(scan_joined(filename, offsets, lines, joined))
        dec = unescape(joined)
        if dec != joined:
            findings.extend(scan_joined(filename, offsets, lines, dec))
        up = joined.upper()
        if up != joined:
            findings.extend(scan_joined(filename, offsets, lines, up, normalized=True))

    return dedupe(findings)


# --------------------------------------------------------------- reporting

def severity_counts(findings):
    counts = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] += 1
    return counts


def findings_table(findings, limit=50):
    rows = ["| Severity | File | Line | Rule | Preview (redacted) |",
            "|---|---|---|---|---|"]
    for f in findings[:limit]:
        icon = SEVERITY_ICON.get(f["severity"], "")
        rows.append(f"| {icon} {f['severity']} | `{f['file']}` | {f['line']} "
                    f"| {f['rule']} | `{f['preview']}` |")
    if len(findings) > limit:
        rows.append(f"| … | | | | and {len(findings) - limit} more |")
    return rows


def build_comment(findings, unscannable, pr_url, blocking=0, threshold="low"):
    lines = [MARKER]
    if not findings:
        lines += ["## ✅ Context Hygiene: resolved", "",
                  "No hardcoded credentials found in the lines this pull request adds."]
    else:
        counts = severity_counts(findings)
        summary = " · ".join(f"{counts[s]} {s}"
                             for s in ("critical", "high", "medium", "low") if counts[s])
        lines += ["## 🔍 Context Hygiene: potential secrets detected", "",
                  f"Found **{len(findings)}** possible secret(s) in the lines this PR adds ({summary}).",
                  ""]
        lines += findings_table(findings)
        lines += [
            "",
            "### How to fix",
            "1. **Revoke the credential now.** It is in the git history the moment this PR was pushed.",
            "2. Move the value to a repository secret (Settings → Secrets and variables → Actions).",
            "3. Reference it in code as an environment variable, never a literal.",
            "4. If the file was committed by mistake, remove it from the index and rotate again.",
            "",
            "> Values above are truncated on purpose. This scanner never prints a secret in full.",
        ]
        if blocking:
            lines += ["", f"**{blocking} finding(s) at or above `{threshold}` — this check fails.**"]
        else:
            lines += ["", f"No finding meets the `{threshold}` failure threshold, so this check "
                          "passes. They are still reported."]

    if unscannable:
        shown = ", ".join(f"`{n}`" for n in unscannable[:15])
        more = f" and {len(unscannable) - 15} more" if len(unscannable) > 15 else ""
        lines += [
            "",
            f"> ⚠️ **{len(unscannable)} file(s) could not be diffed and were NOT scanned:** {shown}{more}.",
            "> GitHub omits the diff for binary, generated or very large files. "
            "Treat those files as unreviewed.",
        ]

    lines += ["", "<sub>Context Hygiene · stdlib-only scanner · blocking check</sub>"]
    return "\n".join(lines)


def build_summary(findings, unscannable, scannable):
    if findings:
        head = f"## 🔍 Context Hygiene — **{len(findings)} finding(s)**"
    elif unscannable:
        head = "## ⚠️ Context Hygiene — clean, with blind spots"
    else:
        head = "## ✅ Context Hygiene — clean"
    out = [head, "", f"Scanned **{scannable}** changed file(s)."]
    if findings:
        out += [""] + findings_table(findings)
    if unscannable:
        out += ["", f"**{len(unscannable)} file(s) not scanned** (no diff available): "
                    + ", ".join(f"`{n}`" for n in unscannable[:15])]
    return "\n".join(out)


def sarif_slug(name):
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def build_sarif(findings):
    """SARIF 2.1.0 so GitHub code scanning renders these natively."""
    level = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    rules, seen = [], set()
    for f in findings:
        rid = sarif_slug(f["rule"])
        if rid in seen:
            continue
        seen.add(rid)
        rules.append({
            "id": rid,
            "name": f["rule"],
            "shortDescription": {"text": f["rule"]},
            "defaultConfiguration": {"level": level[f["severity"]]},
            "helpUri": f"{HOMEPAGE}#how-it-works",
        })
    results = []
    for f in findings:
        results.append({
            "ruleId": sarif_slug(f["rule"]),
            "level": level[f["severity"]],
            "message": {"text": f"{f['rule']} detected: {f['preview']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": {"startLine": max(int(f["line"]), 1)},
                }
            }],
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Context Hygiene",
                "informationUri": HOMEPAGE,
                "version": VERSION,
                "rules": rules,
            }},
            "results": results,
        }],
    }


def write_summary(text):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")
    except OSError:
        pass


def write_sarif(findings):
    """Write SARIF beside the summary. An empty result set is valid SARIF and
    clears previously reported alerts in the code scanning tab."""
    path = os.environ.get("INPUT_SARIF", "context-hygiene.sarif")
    if not path:
        return None
    try:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(build_sarif(findings), fh, indent=2)
        return path
    except OSError as e:
        print(f"::warning::Could not write SARIF to {path}: {e}")
        return None


# ------------------------------------------------------------------ GitHub

def find_our_comment(repo, number, token):
    status, comments = api("GET", f"/repos/{repo}/issues/{number}/comments?per_page=100", token=token)
    if status == 200 and isinstance(comments, list):
        for c in comments:
            if MARKER in (c.get("body") or ""):
                return c.get("id")
    return None


def upsert_comment(repo, number, body, token):
    """Update our previous comment if present, else create one."""
    cid = find_our_comment(repo, number, token)
    if cid:
        s, _ = api("PATCH", f"/repos/{repo}/issues/comments/{cid}", {"body": body}, token)
        return s in (200, 201)
    s, _ = api("POST", f"/repos/{repo}/issues/{number}/comments", {"body": body}, token)
    return s in (200, 201)


def list_pr_files(repo, number, token):
    """Return (files, error). Follows pagination; GitHub caps a PR at ~3000 files."""
    files = []
    for page in range(1, 31):
        status, body = api("GET", f"/repos/{repo}/pulls/{number}/files?per_page=100&page={page}", token=token)
        if status != 200 or not isinstance(body, list):
            msg = body.get("message") if isinstance(body, dict) else "unexpected response"
            return None, f"HTTP {status}: {msg}"
        files.extend(body)
        if len(body) < 100:
            return files, None
    return files, None


def scan_files(entries, cfg):
    """Scan GitHub PR-file entries. Returns (findings, unscannable, skipped)."""
    findings, unscannable, skipped = [], [], []
    for f in entries:
        name = f.get("filename", "?")
        if any(p.search(name) for p in cfg["skip_files"]):
            skipped.append(name)
            continue
        patch = f.get("patch")
        if not patch:
            unscannable.append(name)
            continue
        findings.extend(scan_patch(name, patch))

    if cfg["allow"]:
        findings = [x for x in findings if not any(p.search(x["file"]) for p in cfg["allow"])]
    return findings, unscannable, skipped


def main():
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("INPUT_TOKEN")
    event_path = os.environ.get("GITHUB_EVENT_PATH")
    repo = os.environ.get("GITHUB_REPOSITORY")
    fail_on_findings = os.environ.get("INPUT_FAIL_ON_FINDINGS", "true").lower() != "false"
    fail_on_error = os.environ.get("INPUT_FAIL_ON_ERROR", "true").lower() != "false"
    fail_on_unscanned = os.environ.get("INPUT_FAIL_ON_UNSCANNED", "false").lower() != "false"
    threshold = os.environ.get("INPUT_FAIL_ON_SEVERITY", "low").lower().strip()
    if threshold not in SEVERITY_ORDER:
        print(f"::warning::Unknown fail-on-severity {threshold!r}; falling back to 'low'.")
        threshold = "low"
    min_rank = SEVERITY_ORDER[threshold]

    def bail(msg):
        print(f"::error::{msg}")
        write_summary(
            "## ❌ Context Hygiene — could not scan\n\n"
            f"{msg}\n\n"
            "This check **fails closed**: it cannot confirm this pull request is clean, "
            "so it does not pass it."
        )
        return 1 if fail_on_error else 0

    if not event_path or not os.path.exists(event_path):
        return bail("No GITHUB_EVENT_PATH. This action must run on a pull_request event.")
    try:
        with open(event_path, encoding="utf-8") as fh:
            event = json.load(fh)
    except (OSError, ValueError) as e:
        return bail(f"Could not read the event payload: {e}")

    pr = event.get("pull_request") or {}
    number = pr.get("number") or event.get("number")
    if not repo:
        repo = (event.get("repository") or {}).get("full_name", "")
    if not repo or not token:
        return bail("GITHUB_REPOSITORY and GITHUB_TOKEN are required to read the diff.")
    if not number:
        return bail("No pull request number in the event payload — nothing to scan.")

    files, err = list_pr_files(repo, number, token)
    if err or not isinstance(files, list):
        return bail(f"Could not list the pull request files: {err or 'unknown error'}")

    cfg = load_config()
    if cfg["path"]:
        print(f"Loaded config {cfg['path']}: {len(cfg['allow'])} allow, "
              f"{len(cfg['skip_files'])} skip_files pattern(s).")

    findings, unscannable, skipped = scan_files(files, cfg)
    scannable = len(files) - len(unscannable) - len(skipped)
    pr_url = pr.get("html_url", "")
    blocking = [f for f in findings if SEVERITY_ORDER[f["severity"]] >= min_rank]

    # Both artefacts are written before any exit, so code scanning and the job
    # summary stay in sync with the check result.
    write_summary(build_summary(findings, unscannable, scannable))
    sarif_path = write_sarif(findings)
    if sarif_path:
        print(f"SARIF written to {sarif_path}")

    if findings:
        body = build_comment(findings, unscannable, pr_url, len(blocking), threshold)
        posted = upsert_comment(repo, number, body, token)
        print(f"Scanned {scannable} file(s) -> {len(findings)} finding(s), "
              f"{len(blocking)} at or above '{threshold}'. Comment "
              f"{'updated' if posted else 'FAILED (fork PR or missing permission) — see the job summary'}.")
        blocking_ids = {id(f) for f in blocking}
        for f in findings:
            channel = "error" if id(f) in blocking_ids else "notice"
            print(f"::{channel} file={f['file']},line={f['line']}::{f['rule']} — {f['preview']}")
        if blocking and fail_on_findings:
            return 1
        return 0

    # Clean. Clear any previous alarm rather than leaving a stale one behind.
    if find_our_comment(repo, number, token):
        upsert_comment(repo, number, build_comment([], unscannable, pr_url), token)
        print("Previous findings comment marked resolved.")
    print(f"Scanned {scannable} file(s) -> no findings.")

    if unscannable:
        print(f"::warning::{len(unscannable)} file(s) had no diff and were NOT scanned: "
              + ", ".join(unscannable[:15]))
        return 1 if fail_on_unscanned else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
