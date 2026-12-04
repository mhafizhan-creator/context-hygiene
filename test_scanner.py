"""Verification for the Context Hygiene scanner. Run: python test_scanner.py"""
import importlib.util
import json
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("chscan", os.path.join(HERE, "action", "scan.py"))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# Fake credentials assembled from fragments so this file never contains a
# literal that trips GitHub push protection (which blocked the first attempt).
P = "sk_" + "live_"
STRIPE = P + "51H8xQ2LkdIwHu7ix" + "YzABCdefGHIjklMNOpqrSTUvwx"
AWS_ID = "AKIA" + "IOSFODNN7EXAMPLE"
AWS_SK = "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCYEXAMPLEKEY"
DB_PW = "s3cr3t-" + "Prod-Passw0rd-2026"
SQL_PW = "Str0ng!" + "P@ss#2026x"
PAREN_PW = "P@ss(" + "w0rd)123!"
SPACE_PW = "correct horse " + "battery staple"

results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))


def lines_of(findings):
    return {f["line"] for f in findings}


# ---------------------------------------------------- 1. baseline detection
p1 = f"""@@ -1,4 +1,9 @@
 import os
+AWS_ACCESS_KEY_ID = "{AWS_ID}"
+AWS_SECRET_ACCESS_KEY = "{AWS_SK}"
+DB_PASSWORD = "{DB_PW}"
+MYSQL_PASSWORD = "{SQL_PW}"
+api_key = "changeme"
+TOKEN = "${{GITHUB_TOKEN}}"
+SAFE = os.environ.get("SAFE", "hello")
+STRIPE = "{STRIPE}"
"""
f1 = mod.scan_patch("app/config.py", p1)
L1 = lines_of(f1)
check("AWS access key detected (L2)", 2 in L1)
check("AWS secret key detected (L3)", 3 in L1)
check("snake_case DB_PASSWORD detected (L4)", 4 in L1)
check("password containing @ detected (L5)", 5 in L1)
check("Stripe key detected (L9)", 9 in L1)
check("'changeme' suppressed (L6)", 6 not in L1)
check("'${GITHUB_TOKEN}' suppressed (L7)", 7 not in L1)
check("os.environ.get suppressed (L8)", 8 not in L1)
check("no duplicate findings for one value", len(f1) == len(set((x["line"], x["preview"]) for x in f1)))

blob = " ".join(f["preview"] for f in f1)
check("no full secret in output", not any(s in blob for s in (AWS_ID, AWS_SK, STRIPE, DB_PW, SQL_PW)))

# Template references are not secrets. `${{ secrets.X }}` with spaces is the
# normal GitHub Actions form and was being reported before this test existed.
refs_ok = [
    'GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}',
    'TOKEN: ${{ github.token }}',
    'PASSWORD = "${ MY_VAR }"',
    'SECRET = "{{ vault_secret }}"',
    'API_KEY: $API_KEY_ENV',
    'GITHUB_TOKEN: ${{ inputs.github-token }}',
    'FAIL: ${{ inputs.fail-on-severity }}',
]
for line in refs_ok:
    hits = mod.scan_patch("a.yml", "@@ -1,1 +1,2 @@\n ctx\n+" + line + "\n")
    check(f"template reference not flagged: {line[:34]}", hits == [], str(hits))

# ------------------------------------------------ 2. the six bypasses, fixed
def caught(label, patch, filename="app.py"):
    hits = mod.scan_patch(filename, patch)
    check(f"bypass closed: {label}", len(hits) > 0, f"got {len(hits)}")
    return hits

caught("string concatenation",
       '@@ -1,1 +1,2 @@\n ctx\n+key = "AKIA" + "IOSFODNN7EXAMPLE"\n')
caught("unicode escape",
       '@@ -1,1 +1,2 @@\n ctx\n+key = "AKIA\\u0049OSFODNN7EXAMPLE"\n')
caught("implicit concat split across lines",
       '@@ -1,1 +1,4 @@\n ctx\n+KEY = (\n+    "AKIA"\n+    "IOSFODNN7EXAMPLE"\n')
caught("password containing parentheses",
       f'@@ -1,1 +1,2 @@\n ctx\n+password = "{PAREN_PW}"\n')
caught("password containing spaces",
       f'@@ -1,1 +1,2 @@\n ctx\n+password = "{SPACE_PW}"\n')
caught("runtime construction via .upper()",
       '@@ -1,1 +1,2 @@\n ctx\n+key = ("akia" + "iosfodnn7example").upper()\n')

# ---------------------------------------- 3. two distinct secrets on one line
SPLIT_SK = "sk_" + "live_"
SPLIT_LONG = "51H8xQ2LkdIwHu7ix" + "YzABCdefGHIjklMNOpqrSTUvwx"

# Two complete secrets as separate literals on one line.
p_two = "@@ -1,1 +1,2 @@\n ctx\n" + f'+cfg = "{AWS_ID}" + "{STRIPE}"\n'
two = mod.scan_patch("app.py", p_two)
check("two secrets on one line both reported", len(two) == 2,
      f"got {[x['rule'] for x in two]}")

# One secret cut into three literal fragments. At least one rule must fire.
p_split = (
    "@@ -1,1 +1,2 @@\n ctx\n"
    + '+cfg = "AKIA" + "IOSFODNN7EXAMPLE" + "' + SPLIT_SK + '" + "' + SPLIT_LONG + '"\n'
)
split_hits = mod.scan_patch("app.py", p_split)
check("token split across literal fragments still caught",
      len(split_hits) >= 1, f"got {len(split_hits)}")

# ------------------------------------------ 4. markdown is scanned again
md = mod.scan_patch("README.md", '@@ -1,1 +1,2 @@\n ctx\n+Here is my key: AKIAIOSFODNN7EXAMPLE\n')
check("real key in README.md is caught", len(md) > 0)
md2 = mod.scan_patch("docs/guide.md",
                     f'@@ -1,1 +1,2 @@\n ctx\n+STRIPE_KEY = "{STRIPE}"\n')
check("real key in docs/guide.md is caught", len(md2) > 0)
check("binary/lock files still skipped",
      mod.scan_patch("yarn.lock", '@@ -1,1 +1,2 @@\n ctx\n+AKIAIOSFODNN7EXAMPLE\n') == [])

# ------------------------------------------------- 5. comment-aware generic
prose = mod.scan_patch("app.py",
                       '@@ -1,1 +1,2 @@\n ctx\n+# password = "this is prose and not a real secret at all"\n')
check("prose inside a comment is not a finding", len(prose) == 0, f"got {prose}")
in_comment = mod.scan_patch("app.py",
                            '@@ -1,1 +1,2 @@\n ctx\n+# AKIAIOSFODNN7EXAMPLE\n')
check("real key in a comment still caught by shape rule", len(in_comment) > 0)
dupe = mod.scan_patch("app.py", '@@ -1,1 +1,2 @@\n ctx\n+PASSWORD = "AKIAIOSFODNN7EXAMPLE"\n')
check("specific rule wins over generic for one value",
      len(dupe) == 1 and dupe[0]["rule"] == "AWS Access Key ID", f"got {dupe}")

# ------------------------------------------------------ 6. redaction scaling
short = mod.redact("a" * 9)
masked = short.split(" (")[0]
check("9-char secret reveals nothing", masked == "*" * 9, short)
med = mod.redact("b" * 15)
check("15-char secret reveals 2 chars", med.startswith("bb") and "b" not in med[2:], med)
long = mod.redact("AKIA" + "X" * 14 + "LE")
check("20-char secret reveals 4+2", long.startswith("AKIA") and long.endswith("LE (20 chars)"), long)

# -------------------------------------------------- 7. diff edge cases
p_multi = """@@ -10,3 +10,4 @@
 ctx
+PASSWORD = "HunkOne-Secret-Value"
 ctx
@@ -50,2 +51,3 @@
 ctx
+SECRET_TOKEN = "HunkTwo-Secret-Value"
"""
L2 = sorted(lines_of(mod.scan_patch("a.py", p_multi)))
check("multi-hunk: first hunk at L11", 11 in L2, f"got {L2}")
check("multi-hunk: second hunk at L52", 52 in L2, f"got {L2}")
check("removed (-) line not flagged",
      mod.scan_patch("a.py", '@@ -1,2 +1,1 @@\n-PASSWORD = "Removed-Secret-Value"\n ctx\n') == [])

# ------------------------------------------------------ 8. comment rendering
body = mod.build_comment(f1, [], "https://x/pr/1")
check("comment carries upsert marker", mod.MARKER in body)
check("comment has findings table", "| File | Line | Rule |" in body)
check("comment has fix procedure", "Revoke the credential now" in body)
resolved = mod.build_comment([], [], "")
check("clean PR comment says resolved", "resolved" in resolved.lower())
warned = mod.build_comment([], ["big.bin", "gen.js"], "")
check("unscannable files are named", "big.bin" in warned and "NOT scanned" in warned)
summary = mod.build_summary(f1, ["big.bin"], 7)
check("summary reports scan count", "7" in summary)
check("summary reports blind spots", "big.bin" in summary)

# ------------------------------------------------------ 9. fails CLOSED
def run_main(env):
    saved = dict(os.environ)
    try:
        for k, v in env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        return mod.main()
    finally:
        os.environ.clear()
        os.environ.update(saved)


summ_path = os.path.join(tempfile.gettempdir(), "ch-summary-test.md")
base = {
    "GITHUB_STEP_SUMMARY": summ_path,
    "GITHUB_REPOSITORY": "o/r",
    "GITHUB_TOKEN": "t",
    "INPUT_FAIL_ON_FINDINGS": "true",
    "INPUT_FAIL_ON_ERROR": "true",
}
if os.path.exists(summ_path):
    os.remove(summ_path)

check("fail closed: missing event file -> exit 1",
      run_main({**base, "GITHUB_EVENT_PATH": os.path.join(tempfile.gettempdir(), "nope.json")}) == 1)

ev = os.path.join(tempfile.gettempdir(), "ch-event-test.json")
with open(ev, "w", encoding="utf-8") as fh:
    json.dump({"pull_request": {"number": 1, "html_url": "https://x/pr/1"}}, fh)
check("fail closed: no token or repo -> exit 1",
      run_main({**base, "GITHUB_EVENT_PATH": ev, "GITHUB_TOKEN": None, "GITHUB_REPOSITORY": None}) == 1)

with open(ev, "w", encoding="utf-8") as fh:
    json.dump({"pull_request": {"html_url": "https://x/pr/1"}}, fh)
check("fail closed: event without PR number -> exit 1",
      run_main({**base, "GITHUB_EVENT_PATH": ev}) == 1)

if os.path.exists(summ_path):
    with open(summ_path, encoding="utf-8") as fh:
        s = fh.read()
    check("bail writes a fail-closed job summary", "fails closed" in s)
    os.remove(summ_path)
else:
    check("bail writes a fail-closed job summary", False, "summary file not created")
os.path.exists(ev) and os.remove(ev)

# --------------------------------- 9a. no fabricated casing in the output
p_demo = (
    '@@ -1,1 +1,4 @@\n ctx\n'
    f'+AWS_ACCESS_KEY_ID = "{AWS_ID}"\n'
    f'+AWS_SECRET_ACCESS_KEY = "{AWS_SK}"\n'
    f'+DB_PASSWORD = "{DB_PW}"\n'
    '+SAFE_SETTING = os.environ.get("SAFE_SETTING", "hello")\n'
)
demo = mod.scan_patch("app/config.py", p_demo)
check("no duplicate from the uppercased variant", len(demo) == 3,
      f"got {[(x['rule'], x['preview']) for x in demo]}")
check("reported casing is the casing in the source",
      all(x["preview"].startswith(("AKIA", "wJal", "s3cr")) for x in demo),
      str([x["preview"] for x in demo]))

# ---------------------------------------------------------- 9b. config
cfg_off = {"allow": [], "skip_files": [], "path": None}
entries = [
    {"filename": "app/config.py", "patch": '@@ -1,1 +1,2 @@\n ctx\n+PASSWORD = "AKIAIOSFODNN7EXAMPLE"\n'},
    {"filename": "tests/fixtures/fake.py", "patch": '@@ -1,1 +1,2 @@\n ctx\n+PASSWORD = "AKIAIOSFODNN7EXAMPLE"\n'},
    {"filename": "vendor/lib.py", "patch": '@@ -1,1 +1,2 @@\n ctx\n+PASSWORD = "AKIAIOSFODNN7EXAMPLE"\n'},
    {"filename": "huge.bin", "patch": None},
]
found, unscan, skipped = mod.scan_files(entries, cfg_off)
check("config off: all three scanned", len(found) == 3, f"got {len(found)}")
check("config off: missing patch reported unscannable", unscan == ["huge.bin"], str(unscan))
check("config off: nothing skipped", skipped == [])

cfg_on = {
    "allow": mod.compile_patterns(["^tests/fixtures/"]),
    "skip_files": mod.compile_patterns(["^vendor/"]),
    "path": "x",
}
found2, unscan2, skipped2 = mod.scan_files(entries, cfg_on)
check("skip_files excludes a path", skipped2 == ["vendor/lib.py"], str(skipped2))
check("allow suppresses a finding", len(found2) == 1 and found2[0]["file"] == "app/config.py",
      f"got {[x['file'] for x in found2]}")
check("unscannable still reported under config", unscan2 == ["huge.bin"], str(unscan2))

bad = mod.compile_patterns(["^tests/", "(["])
check("invalid regex is dropped, not fatal", len(bad) == 1)

conf_path = os.path.join(tempfile.gettempdir(), "ch-conf-test.json")
with open(conf_path, "w", encoding="utf-8") as fh:
    json.dump({"allow": ["^a/"], "skip_files": ["^b/"], "extra": 1}, fh)
saved_cfg_env = os.environ.get("INPUT_CONFIG")
os.environ["INPUT_CONFIG"] = conf_path
loaded = mod.load_config()
if saved_cfg_env is None:
    os.environ.pop("INPUT_CONFIG", None)
else:
    os.environ["INPUT_CONFIG"] = saved_cfg_env
os.remove(conf_path)
check("load_config reads allow", len(loaded["allow"]) == 1)
check("load_config reads skip_files", len(loaded["skip_files"]) == 1)
check("load_config ignores unknown keys", "extra" not in loaded)

missing_path = os.path.join(tempfile.gettempdir(), "definitely-not-a-config.json")
os.environ["INPUT_CONFIG"] = missing_path
missing = mod.load_config()
os.environ.pop("INPUT_CONFIG", None)
check("missing config is not an error", missing["path"] is None)

# This repository ships its own config; make sure it loads and does its job.
repo_cfg = mod.load_config() if os.path.exists(os.path.join(HERE, ".context-hygiene.json")) else None
if repo_cfg is not None:
    check("repo config loads", bool(repo_cfg["allow"]))
    check("repo config exempts the test fixtures",
          any(p.search("test_scanner.py") for p in repo_cfg["allow"]))
    check("repo config still scans shipped code",
          not any(p.search("action/scan.py") for p in repo_cfg["allow"]))

# ------------------------------- 9c. severity, providers, entropy, SARIF
check("every finding carries a valid severity",
      all(h["severity"] in mod.SEVERITY_ORDER for h in f1))
aws = [h for h in f1 if h["rule"] == "AWS Access Key ID"]
check("AWS access key is critical", bool(aws) and aws[0]["severity"] == "critical")
check("severity counts sum to the finding count",
      sum(mod.severity_counts(f1).values()) == len(f1))
check("severity ordering is monotonic",
      mod.SEVERITY_ORDER["low"] < mod.SEVERITY_ORDER["medium"]
      < mod.SEVERITY_ORDER["high"] < mod.SEVERITY_ORDER["critical"])


def caught_by(body, rule):
    hits = mod.scan_patch("a.py", "@@ -1,1 +1,2 @@\n ctx\n+" + body + "\n")
    return rule in {h["rule"] for h in hits}


providers = [
    ("OpenAI API Key", 'KEY = "sk-' + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" + '"'),
    ("Anthropic API Key", 'KEY = "sk-ant-api03-' + "AbC1dEf2GhI3jKl4MnO5pQr6" + '"'),
    ("SendGrid API Key", 'KEY = "SG.' + "AbC1dEf2GhI3jKl4" + "." + "MnO5pQr6StU7vWx8Yz9aB0cD1eF2gH3" + '"'),
    ("Twilio API Key", 'SID = "SK' + "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6" + '"'),
    ("Mailgun API Key", 'KEY = "key-' + "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6" + '"'),
    ("npm Token", 'TOK = "npm_' + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8" + '"'),
    ("Database URL with Password",
     'DB = "postgres://admin:' + "Sup3rS3cret" + '@db.internal:5432/app"'),
    ("Azure Storage Account Key",
     'CONN = "AccountName=x;AccountKey=' + ("A" * 20)
     + "b1C2d3E4f5G6h7I8j9K0l1M2n3O4p5Q6r7S8t9U0v1W2x3Y4z5" + '"'),
]
for rule, body in providers:
    check(f"provider rule: {rule}", caught_by(body, rule))

check("Stripe live and test keys are different rules",
      caught_by('K = "' + "sk_" + "live_" + "a" * 30 + '"', "Stripe Live Key")
      and caught_by('K = "' + "sk_" + "test_" + "a" * 30 + '"', "Stripe Test Key"))

# entropy heuristic
check("entropy fires on a random-looking literal", mod.looks_random("aB3xK9mQ2pL7vN4wR8tY6uZ1"))
check("entropy ignores a hex digest", not mod.looks_random("5d41402abc4b2a76b9719d911017c592"))
check("entropy ignores a uuid", not mod.looks_random("550e8400-e29b-41d4-a716-446655440000"))
check("entropy ignores plain words", not mod.looks_random("context-hygiene-scanner"))
check("entropy ignores urls", not mod.looks_random("https://example.com/path/to/thing"))
check("entropy ignores short values", not mod.looks_random("ab12CD34"))
ent = mod.scan_patch("a.py", '@@ -1,1 +1,2 @@\n ctx\n+X = "aB3xK9mQ2pL7vN4wR8tY6uZ1"\n')
check("entropy finding is reported", any(h["rule"] == mod.ENTROPY for h in ent), str(ent))
check("entropy finding is medium severity",
      all(h["severity"] == "medium" for h in ent if h["rule"] == mod.ENTROPY))

# SARIF
sarif = mod.build_sarif(f1)
check("sarif is 2.1.0", sarif["version"] == "2.1.0")
check("sarif has exactly one run", len(sarif["runs"]) == 1)
run = sarif["runs"][0]
check("sarif driver is named", run["tool"]["driver"]["name"] == "Context Hygiene")
check("sarif declares at least one rule", len(run["tool"]["driver"]["rules"]) >= 1)
check("sarif results match the findings", len(run["results"]) == len(f1))
check("sarif levels are valid",
      all(r["level"] in ("error", "warning", "note") for r in run["results"]))
check("sarif rule ids are slugs",
      all(re.fullmatch(r"[a-z0-9-]+", r["ruleId"]) for r in run["results"]))
check("sarif line numbers are >= 1",
      all(r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
          for r in run["results"]))
check("sarif is json serialisable", isinstance(json.dumps(sarif), str))
check("empty finding set still yields valid sarif",
      mod.build_sarif([])["runs"][0]["results"] == [])

# comment reflects the threshold
passing = mod.build_comment(f1, [], "", 0, "critical")
check("comment says the check passes when nothing meets the threshold", "passes" in passing)
failing = mod.build_comment(f1, [], "", len(f1), "low")
check("comment says the check fails when findings block", "this check fails" in failing)
check("comment table has a severity column", "| Severity |" in failing)
check("comment summarises severities", "critical" in failing)

# ---------------------------------------------------------- 10. tree hygiene
offenders = []
for dirpath, dirnames, filenames in os.walk(HERE):
    dirnames[:] = [d for d in dirnames if d not in (".git", "__pycache__")]
    for fn in filenames:
        if not fn.endswith((".py", ".yml", ".md", ".html")):
            continue
        path = os.path.join(dirpath, fn)
        with open(path, encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
        if STRIPE in text or AWS_SK in text:
            offenders.append(os.path.relpath(path, HERE))
check("repo tree free of literal secrets", not offenders, str(offenders))

def failures():
    return [n for n, ok, _ in results if not ok]


def test_assertions():
    """pytest entry point — one test over every check above.

    The checks run at import time, so `pytest test_scanner.py` and
    `python test_scanner.py` report the same result.
    """
    bad = failures()
    assert not bad, f"{len(bad)} failed: " + "; ".join(bad)


if __name__ == "__main__":
    for name, ok, detail in results:
        print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not ok else ""))
    bad = failures()
    print(f"\n{len(results) - len(bad)}/{len(results)} passed")
    if bad:
        print("FAILED: " + ", ".join(bad))
    sys.exit(1 if bad else 0)
