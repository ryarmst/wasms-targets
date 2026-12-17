"""Run every smoke test against the compose stack. Exit status is non-zero if any app fails.

Usage: python3 run_all.py [app ...]
Restart the stack first (docker compose restart) for clean state: some checks change data.
"""
import os
import subprocess
import sys

APPS = ["shopfront", "bookhive", "clinicdesk", "ledgerline", "tenantly"]
here = os.path.dirname(os.path.abspath(__file__))
failed = []
for app in sys.argv[1:] or APPS:
    print(f"\n##### {app}")
    r = subprocess.run([sys.executable, os.path.join(here, f"{app}.py")], cwd=here, capture_output=True, text=True, timeout=300)
    lines = (r.stdout + r.stderr).splitlines()
    passed = sum("[ok" in l for l in lines)
    for l in lines:
        if "[ok" not in l and l.strip() and not l.startswith("=="):
            print("  " + l)
    print(f"  {passed} passed" + ("" if r.returncode == 0 else "  <-- FAILED"))
    if r.returncode:
        failed.append(app)
print("\nall apps passed" if not failed else f"\nfailed: {', '.join(failed)}")
sys.exit(1 if failed else 0)
