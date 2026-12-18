import ast
import os
import re
import time
import urllib.parse
import urllib.request

TARGET_FILE = os.path.join(os.path.dirname(__file__), "demo_restaurant_app", "app.py")
TARGET_URL = "http://127.0.0.1:5000"
PAYLOAD = "' OR '1'='1"

VULN_LINE = '''query = f"SELECT id, customer_name, phone, email, guests, booking_date, notes FROM bookings WHERE customer_name = '{search}'"'''
VULN_EXEC = "c.execute(query)"

PATCH_BLOCK = '''query = "SELECT id, customer_name, phone, email, guests, booking_date, notes FROM bookings WHERE customer_name = ?"
            c.execute(query, (search,))'''


def http_get(path):
    url = f"{TARGET_URL}{path}"
    with urllib.request.urlopen(url, timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8", errors="ignore")


def phase_1_find(source):
    print("\n[PHASE 1: FIND] Parsing app.py AST & scanning for vulnerabilities...")
    time.sleep(1)
    tree = ast.parse(source)
    findings = []

    for node in ast.walk(tree):
        # Detect hardcoded secret_key
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Attribute) and target.attr == "secret_key":
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        findings.append(("HARDCODED_SECRET", node.lineno, f'app.secret_key = "{node.value.value}"'))

        # Detect f-string SQL query
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.JoinedStr):
            line_text = ast.get_source_segment(source, node) or ""
            if "SELECT " in line_text.upper() and "WHERE" in line_text.upper():
                findings.append(("SQL_INJECTION", node.lineno, line_text))

    for kind, lineno, snippet in findings:
        print(f"  -> [FLAGGED] {kind} on line {lineno}: {snippet.strip()}")
    return findings


def phase_2_exploit():
    print(f"\n[PHASE 2: EXPLOIT] Running PoC payload against {TARGET_URL}/admin ...")
    time.sleep(1)
    encoded = urllib.parse.quote(PAYLOAD)
    status, html = http_get(f"/admin?search={encoded}")

    leaked = [name for name in ["Rohan Sharma", "Ananya Nair", "Vikram Patel", "Meera Rao"] if name in html]
    if status == 200 and len(leaked) >= 2:
        print(f"  -> [PROVEN REAL] HTTP {status} — Leaked {len(leaked)} customer records: {', '.join(leaked)}")
        return True
    print("  -> [NOT EXPLOITABLE] Payload did not leak records.")
    return False


def phase_3_patch(source):
    print("\n[PHASE 3: PATCH] Applying parameterized SQL fix directly to demo_restaurant_app/app.py ...")
    time.sleep(1)
    patched = source.replace(
        f"{VULN_LINE}\n            {VULN_EXEC}",
        PATCH_BLOCK
    )
    if patched == source:
        print("  -> [SKIP] Already patched or line not found.")
        return False

    with open(TARGET_FILE, "w", encoding="utf-8") as f:
        f.write(patched)

    print("  -> [WRITTEN] Patched app.py on disk. Waiting 2s for Flask auto-reload...")
    time.sleep(2)
    return True


def phase_4_reverify():
    print("\n[PHASE 4: RE-VERIFY] Running two independent checks...")
    time.sleep(1)

    # Check A: Original exploit must now fail
    encoded = urllib.parse.quote(PAYLOAD)
    status_atk, html_atk = http_get(f"/admin?search={encoded}")
    leaked = [name for name in ["Rohan Sharma", "Ananya Nair", "Vikram Patel", "Meera Rao"] if name in html_atk]
    exploit_blocked = (status_atk == 200 and len(leaked) == 0)
    print(f"  -> [{'PASS' if exploit_blocked else 'FAIL'}] Original exploit blocked (0 records leaked)")

    # Check B: Normal website functionality must still work
    status_home, _ = http_get("/")
    status_legit, html_legit = http_get("/admin?search=" + urllib.parse.quote("Rohan Sharma"))
    site_works = (status_home == 200 and status_legit == 200 and "Rohan Sharma" in html_legit)
    print(f"  -> [{'PASS' if site_works else 'FAIL'}] Legitimate booking lookup & homepage still work")

    if exploit_blocked and site_works:
        print("\n[VERIFIED] PatchProof closed the vulnerability with zero regression!")
    else:
        print("\n[FAILED] Verification did not pass.")


def run_pipeline():
    with open(TARGET_FILE, "r", encoding="utf-8") as f:
        source = f.read()

    findings = phase_1_find(source)
    if not any(kind == "SQL_INJECTION" for kind, _, _ in findings):
        print("\nNo SQL injection left to patch. Everything looks clean.")
        return

    if phase_2_exploit():
        if phase_3_patch(source):
            phase_4_reverify()


if __name__ == "__main__":
    print("=" * 60)
    print("PatchProof Offline Engine — Watching demo_restaurant_app/app.py")
    print("=" * 60)
    input("Press ENTER to trigger autonomous Find -> Exploit -> Patch -> Re-verify loop...")
    run_pipeline()