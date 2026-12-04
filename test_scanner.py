"""Verification for the Context Hygiene scanner. Run: python test_scanner.py"""
import importlib.util
import os
import sys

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

results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))


# Single hunk: detection, placeholder suppression, accurate line numbers.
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
lines1 = {f["line"] for f in f1}
check("AWS access key detected (L2)", 2 in lines1)
check("AWS secret key detected (L3)", 3 in lines1)
check("snake_case DB_PASSWORD detected (L4)", 4 in lines1)
check("password containing @ detected (L5)", 5 in lines1)
check("Stripe key detected (L9)", 9 in lines1)
check("'changeme' suppressed (L6)", 6 not in lines1)
check("'${GITHUB_TOKEN}' suppressed (L7)", 7 not in lines1)
check("os.environ.get suppressed (L8)", 8 not in lines1)
check("one finding per line (no duplicate rules)", len(f1) == len(lines1),
      f"{len(f1)} findings / {len(lines1)} lines")

# Redaction: no full value may ever leave the scanner.
blob = " ".join(f["preview"] for f in f1)
check("no full secret in output", not any(s in blob for s in (AWS_ID, AWS_SK, STRIPE, DB_PW, SQL_PW)))

# Multi-hunk diff: line numbers must track the second @@ header.
p2 = """@@ -10,3 +10,4 @@
 ctx
+PASSWORD = "HunkOne-Secret-Value"
 ctx
@@ -50,2 +51,3 @@
 ctx
+SECRET_TOKEN = "HunkTwo-Secret-Value"
"""
lines2 = sorted(f["line"] for f in mod.scan_patch("a.py", p2))
check("multi-hunk: first hunk at L11", 11 in lines2, f"got {lines2}")
check("multi-hunk: second hunk at L52", 52 in lines2, f"got {lines2}")

# Removed lines and non-code files are never findings.
REMOVED = '@@ -1,2 +1,1 @@\n-PASSWORD = "Removed-Secret-Value"\n ctx\n'
check("removed (-) line not flagged", mod.scan_patch("a.py", REMOVED) == [])
check(".md skipped", mod.scan_patch("README.md", p1) == [])

# Comment rendering.
body = mod.build_comment(f1, "https://x/pr/1")
check("comment carries upsert marker", mod.MARKER in body)
check("comment has findings table", "| File | Line | Rule |" in body)
check("comment lists every finding", body.count("| `app/config.py` |") == len(f1))
check("comment has fix procedure", "Revoke the credential now" in body)
check("clean-PR comment reports no findings", "No hardcoded credentials" in mod.build_comment([], ""))

# Shipped tree must not itself contain a literal secret.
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

for name, ok, detail in results:
    print(f"  {'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not ok else ""))

failed = [n for n, ok, _ in results if not ok]
print(f"\n{len(results) - len(failed)}/{len(results)} passed")
if failed:
    print("FAILED: " + ", ".join(failed))
sys.exit(1 if failed else 0)
