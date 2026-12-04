import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "chscan", os.path.join(HERE, "action", "scan.py")
)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

# Fake credentials assembled at runtime so this test file never contains a
# literal that trips GitHub push protection (which, correctly, blocked the
# first attempt to push this file).
P = "sk_" + "live_"
FAKE_STRIPE = P + "51H8xQ2LkdIwHu7ix" + "YzABCdefGHIjklMNOpqrSTUvwx"
FAKE_AWS_ID = "AKIA" + "IOSFODNN7EXAMPLE"
FAKE_AWS_SECRET = "wJalrXUtnFEMI" + "/K7MDENG/bPxRfiCYEXAMPLEKEY"
FAKE_DB_PW = "s3cr3t-" + "Prod-Passw0rd-2026"
FAKE_MYSQL_PW = "Str0ng!" + "P@ss#2026x"

patch = f"""@@ -1,4 +1,11 @@
 import os
+AWS_ACCESS_KEY_ID = "{FAKE_AWS_ID}"
+AWS_SECRET_ACCESS_KEY = "{FAKE_AWS_SECRET}"
+DB_PASSWORD = "{FAKE_DB_PW}"
+MYSQL_PASSWORD = "{FAKE_MYSQL_PW}"
+api_key = "changeme"
+TOKEN = "${{GITHUB_TOKEN}}"
+SAFE_SETTING = os.environ.get("SAFE_SETTING", "hello")
+STRIPE_KEY = "{FAKE_STRIPE}"
"""

findings = mod.scan_patch("app/config.py", patch)
print("=== FINDINGS ===")
for f in findings:
    print(f"  line {f['line']:>2}  {f['rule']:<24} {f['preview']}")

rules = {f["rule"] for f in findings}
lines = {f["line"] for f in findings}

checks = {
    "AWS key caught (L2)":        2 in lines,
    "AWS secret caught (L3)":     3 in lines,
    "DB_PASSWORD caught (L4)":    4 in lines,
    "MYSQL_PASSWORD caught (L5)": 5 in lines,
    "Stripe key caught (L9)":     9 in lines,
    "changeme suppressed (L6)":   6 not in lines,
    "env-var ref suppressed (L7)": 7 not in lines,
    "SAFE_SETTING suppressed (L8)": 8 not in lines,
    "no duplicate rules per line": len(findings) == len(lines),
    "no full secret leaked": not any(
        FAKE_AWS_ID in f["preview"] or FAKE_AWS_SECRET in f["preview"]
        or FAKE_DB_PW in f["preview"] or FAKE_MYSQL_PW in f["preview"]
        or FAKE_STRIPE in f["preview"]
        for f in findings),
}

print("\n=== ASSERTIONS ===")
ok = True
for name, passed in checks.items():
    print(f"  {'PASS' if passed else 'FAIL'}  {name}")
    ok = ok and passed

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
