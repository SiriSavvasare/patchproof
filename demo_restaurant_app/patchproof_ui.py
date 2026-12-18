from flask import Flask, jsonify, render_template_string
import ast
import os
import time
import urllib.parse
import urllib.request

app = Flask(__name__)
TARGET_FILE = os.path.join(os.path.dirname(__file__), "app.py")

TARGET_URL = "http://127.0.0.1:5000"
PAYLOAD = "' OR '1'='1"

VULN_LINE = '''query = f"SELECT id, customer_name, phone, email, guests, booking_date, notes FROM bookings WHERE customer_name = '{search}'"'''
VULN_EXEC = "c.execute(query)"

PATCH_BLOCK = '''query = "SELECT id, customer_name, phone, email, guests, booking_date, notes FROM bookings WHERE customer_name = ?"
            c.execute(query, (search,))'''

HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>PatchProof — Autonomous Security Engine</title>
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen p-8">
  <div class="max-w-3xl mx-auto">
    <div class="flex items-center justify-between border-b border-slate-800 pb-5 mb-8">
      <div>
        <h1 class="text-2xl font-bold text-sky-400">PatchProof Security Engine</h1>
        <p class="text-xs text-slate-400 mt-1">Target: Spice &amp; Ember Bistro (http://127.0.0.1:5000) • Offline Mode</p>
      </div>
      <div class="flex gap-3">
        <button onclick="resetDemo()"
          class="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 transition">
          Reset Bug
        </button>
        <button id="runBtn" onclick="runPipeline()"
          class="px-5 py-2 rounded-lg bg-sky-500 hover:bg-sky-400 text-slate-950 text-sm font-semibold transition">
          Scan &amp; Auto-Patch
        </button>
      </div>
    </div>

    <div id="steps" class="space-y-4">
      <div id="step1" class="p-5 rounded-xl bg-slate-900 border border-slate-800">
        <div class="flex justify-between items-center">
          <h2 class="font-semibold text-sm">1. Find (Static AST Scan)</h2>
          <span id="badge1" class="text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-400">Waiting</span>
        </div>
        <p id="msg1" class="text-xs text-slate-400 mt-2 font-mono"></p>
      </div>

      <div id="step2" class="p-5 rounded-xl bg-slate-900 border border-slate-800">
        <div class="flex justify-between items-center">
          <h2 class="font-semibold text-sm">2. Exploit (Live Sandbox Proof)</h2>
          <span id="badge2" class="text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-400">Waiting</span>
        </div>
        <p id="msg2" class="text-xs text-slate-400 mt-2 font-mono"></p>
      </div>

      <div id="step3" class="p-5 rounded-xl bg-slate-900 border border-slate-800">
        <div class="flex justify-between items-center">
          <h2 class="font-semibold text-sm">3. Patch (Automated Fix)</h2>
          <span id="badge3" class="text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-400">Waiting</span>
        </div>
        <p id="msg3" class="text-xs text-slate-400 mt-2 font-mono"></p>
      </div>

      <div id="step4" class="p-5 rounded-xl bg-slate-900 border border-slate-800">
        <div class="flex justify-between items-center">
          <h2 class="font-semibold text-sm">4. Re-verify (Exploit Blocked + Site Works)</h2>
          <span id="badge4" class="text-xs px-2.5 py-1 rounded-full bg-slate-800 text-slate-400">Waiting</span>
        </div>
        <p id="msg4" class="text-xs text-slate-400 mt-2 font-mono"></p>
      </div>
    </div>
  </div>

  <script>
    function setStep(num, status, color, msg) {
      const badge = document.getElementById("badge" + num);
      const text = document.getElementById("msg" + num);
      badge.textContent = status;
      badge.className = "text-xs px-2.5 py-1 rounded-full " + color;
      text.textContent = msg;
    }

    async function runPipeline() {
      const btn = document.getElementById("runBtn");
      btn.disabled = true;
      btn.textContent = "Running...";
      for (let i = 1; i <= 4; i++) setStep(i, "Waiting", "bg-slate-800 text-slate-400", "");

      const res = await fetch("/api/run", { method: "POST" });
      const data = await res.json();

      setStep(1, data.find.ok ? "Found Bug" : "Clean",
        data.find.ok ? "bg-red-900/60 text-red-300" : "bg-emerald-900/60 text-emerald-300",
        data.find.msg);

      if (data.exploit) {
        await new Promise(r => setTimeout(r, 900));
        setStep(2, data.exploit.ok ? "Proven Real" : "Blocked",
          data.exploit.ok ? "bg-red-900/60 text-red-300" : "bg-slate-800 text-slate-300",
          data.exploit.msg);
      }
      if (data.patch) {
        await new Promise(r => setTimeout(r, 900));
        setStep(3, data.patch.ok ? "Patched" : "Skipped",
          data.patch.ok ? "bg-amber-900/60 text-amber-300" : "bg-slate-800 text-slate-300",
          data.patch.msg);
      }
      if (data.verify) {
        await new Promise(r => setTimeout(r, 900));
        setStep(4, data.verify.ok ? "Verified Safe" : "Failed",
          data.verify.ok ? "bg-emerald-900/60 text-emerald-300" : "bg-red-900/60 text-red-300",
          data.verify.msg);
      }
      btn.disabled = false;
      btn.textContent = "Scan & Auto-Patch";
    }

    async function resetDemo() {
      await fetch("/api/reset", { method: "POST" });
      for (let i = 1; i <= 4; i++) setStep(i, "Reset", "bg-slate-800 text-slate-400", "Vulnerability restored for demo.");
    }
  </script>
</body>
</html>
"""

def http_get(path):
    with urllib.request.urlopen(f"{TARGET_URL}{path}", timeout=5) as resp:
        return resp.status, resp.read().decode("utf-8", errors="ignore")

@app.route("/")
def index():
    return render_template_string(HTML)

@app.route("/api/run", methods=["POST"])
def run_pipeline():
    with open(TARGET_FILE, "r", encoding="utf-8") as f:
        source = f.read()

    # Phase 1: Find
    tree = ast.parse(source)
    sql_line = None
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.JoinedStr):
            seg = ast.get_source_segment(source, node) or ""
            if "SELECT " in seg.upper() and "WHERE" in seg.upper():
                sql_line = node.lineno
                break

    if not sql_line:
        return jsonify({
            "find": {"ok": False, "msg": "No SQL injection found. app.py is already clean."}
        })

    result = {
        "find": {"ok": True, "msg": f"SQL Injection flagged in app.py (line {sql_line}): raw f-string query."}
    }

    # Phase 2: Exploit
    encoded = urllib.parse.quote(PAYLOAD)
    status, html = http_get(f"/admin?search={encoded}")
    leaked = [n for n in ["Rohan Sharma", "Ananya Nair", "Vikram Patel", "Meera Rao"] if n in html]
    if status == 200 and len(leaked) >= 2:
        result["exploit"] = {"ok": True, "msg": f"Payload \"' OR '1'='1\" leaked {len(leaked)} customer records: {', '.join(leaked)}"}
    else:
        result["exploit"] = {"ok": False, "msg": "Payload did not leak records."}
        return jsonify(result)

    # Phase 3: Patch
    patched = source.replace(f"{VULN_LINE}\n            {VULN_EXEC}", PATCH_BLOCK)
    with open(TARGET_FILE, "w", encoding="utf-8") as f:
        f.write(patched)
    result["patch"] = {"ok": True, "msg": "Replaced string concatenation with parameterized SQL (?) on disk."}
    time.sleep(2)  # wait for Flask auto-reload

    # Phase 4: Re-verify
    _, html_atk = http_get(f"/admin?search={encoded}")
    leaked_after = [n for n in ["Rohan Sharma", "Ananya Nair", "Vikram Patel", "Meera Rao"] if n in html_atk]
    status_home, _ = http_get("/")
    ok = (len(leaked_after) == 0 and status_home == 200)
    result["verify"] = {
        "ok": ok,
        "msg": "Exploit blocked (0 rows leaked) • Restaurant homepage returns 200 OK." if ok else "Verification failed."
    }
    return jsonify(result)

@app.route("/api/reset", methods=["POST"])
def reset_demo():
    with open(TARGET_FILE, "r", encoding="utf-8") as f:
        source = f.read()
    restored = source.replace(PATCH_BLOCK, f"{VULN_LINE}\n            {VULN_EXEC}")
    with open(TARGET_FILE, "w", encoding="utf-8") as f:
        f.write(restored)
    time.sleep(1.5)
    return jsonify({"ok": True})

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8000, debug=False)