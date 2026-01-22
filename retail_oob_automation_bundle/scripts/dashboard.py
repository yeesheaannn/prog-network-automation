from __future__ import annotations

import os
import sys
import subprocess
from pathlib import Path
from typing import List, Optional

from flask import Flask, render_template_string, request

# ----------------------------
# Paths (robust repo-root detection)
# ----------------------------
BASE = Path(__file__).resolve().parent

# If this file is in scripts/, repo root is parent. If it's at root, root is BASE.
if (BASE / "scripts").exists():
    ROOT = BASE
elif (BASE.parent / "scripts").exists():
    ROOT = BASE.parent
else:
    ROOT = BASE

PY = sys.executable  # use current venv interpreter

HTML = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Retail Automation Dashboard</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 18px; }
    .row { display: flex; gap: 18px; flex-wrap: wrap; }
    .card { border: 1px solid #ddd; padding: 12px; border-radius: 10px; min-width: 320px; }
    .card h3 { margin: 0 0 10px 0; }
    input[type="text"], input[type="number"] { width: 100%; padding: 8px; box-sizing: border-box; }
    label { font-size: 12px; color: #444; }
    button { padding: 8px 12px; margin: 4px 4px 0 0; }
    pre { white-space: pre-wrap; border: 1px solid #ccc; padding: 12px; border-radius: 10px; background: #fafafa; }
    .hint { font-size: 12px; color: #666; margin-top: 6px; }
  </style>
</head>
<body>
  <h2>Retail Automation Dashboard (OOB SSH)</h2>
  <p>Runs local scripts in <code>{{ root }}</code> and shows stdout/stderr. Intended for demo and operator convenience.</p>

  <form method="post" action="/run">
    <div class="row">

      <div class="card">
        <h3>Topology / Branch</h3>
        <label>Branch ID (for Add Branch / Seed Only Branch)</label>
        <input type="number" name="branch_id" min="1" placeholder="e.g. 3" value="{{ branch_id or '' }}">
        <div class="hint">Add-branch will update topology.yaml, regenerate YAMLs, and generate seed files for that branch.</div>
        <button name="cmd" value="add_branch">Add Branch</button>
        <button name="cmd" value="build_dynamic">Build YAMLs (build_dynamic.py)</button>
        <button name="cmd" value="seed_all">Generate Seed (ALL from topology)</button>
        <button name="cmd" value="seed_one">Generate Seed (ONLY this branch)</button>
      </div>

      <div class="card">
        <h3>Render / Push</h3>
        <button name="cmd" value="render">Render configs</button>
        <button name="cmd" value="push_router">Push routers</button>
        <button name="cmd" value="push_switch">Push switches</button>

        <label style="margin-top:10px; display:block;">Push ONLY devices (comma-separated)</label>
        <input type="text" name="only_devices" placeholder="e.g. R-B3,S-B3" value="{{ only_devices or '' }}">
        <button name="cmd" value="push_only">Push ONLY</button>

        <div class="hint">Use Push ONLY to avoid touching HQ when adding a new branch.</div>
      </div>

      <div class="card">
        <h3>Validation / Evidence</h3>
        <label>Drift ONLY device (optional)</label>
        <input type="text" name="drift_only" placeholder="e.g. R-B3 (leave blank for ALL)" value="{{ drift_only or '' }}">

        <label style="display:block; margin-top:10px;">
          <input type="checkbox" name="drift_active" value="1" {% if drift_active %}checked{% endif %}>
          Drift active (generate traffic / verify NAT+IPsec)
        </label>

        <label style="display:block; margin-top:10px;">NAT target (fake Internet) for drift active (optional)</label>
        <input type="text" name="nat_target" placeholder="e.g. 8.8.8.8" value="{{ nat_target or '' }}">

        <button name="cmd" value="drift">Drift check</button>
        <button name="cmd" value="audit">Audit evidence</button>
        <button name="cmd" value="test">Test harness</button>

        <div class="hint">
          Drift report: <code>out/evidence/drift_report.json</code><br>
          Audit report: <code>out/evidence/audit_results.json</code>
        </div>
      </div>

      <div class="card">
        <h3>Rollback</h3>
        <button name="cmd" value="deconfig_safe">Deconfigure (SAFE)</button>
        <button name="cmd" value="deconfig_full">Deconfigure (FULL)</button>
        <div class="hint">SAFE preserves MGMT reachability. FULL may break SSH (removes more).</div>
      </div>

    </div>

    <p style="margin-top:14px;"></p>
    <pre>{{ output }}</pre>
  </form>
</body>
</html>
"""

app = Flask(__name__)


def run_cmd(cmd: List[str], timeout: int = 600) -> str:
    """
    Run a command in repo root, capture stdout/stderr, and return a formatted output string.
    Uses the current Python interpreter (venv-safe).
    """
    try:
        p = subprocess.run(
            cmd,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        header = f"$ {' '.join(cmd)}\n\n[exit_code={p.returncode}]\n\n"
        out = p.stdout or ""
        err = p.stderr or ""
        return header + out + ("\n" if out and not out.endswith("\n") else "") + err
    except subprocess.TimeoutExpired:
        return f"$ {' '.join(cmd)}\n\nERROR: Command timed out after {timeout}s\n"
    except Exception as e:
        return f"$ {' '.join(cmd)}\n\nERROR: {e}\n"


def need_branch_id(branch_id_raw: str) -> Optional[int]:
    branch_id_raw = (branch_id_raw or "").strip()
    if not branch_id_raw:
        return None
    try:
        v = int(branch_id_raw)
        if v < 1:
            return None
        return v
    except ValueError:
        return None


@app.get("/")
def index():
    return render_template_string(
        HTML,
        output="",
        root=str(ROOT),
        branch_id="",
        only_devices="",
        drift_only="",
        drift_active=False,
        nat_target="",
    )


@app.post("/run")
def run():
    action = (request.form.get("cmd", "") or "").strip()

    branch_id = need_branch_id(request.form.get("branch_id", ""))
    only_devices = (request.form.get("only_devices", "") or "").strip()
    drift_only = (request.form.get("drift_only", "") or "").strip()
    drift_active = bool(request.form.get("drift_active"))
    nat_target = (request.form.get("nat_target", "") or "").strip()

    cmd: Optional[List[str]] = None

    # ----------------------------
    # Topology / YAML generation
    # ----------------------------
    if action == "build_dynamic":
        cmd = [PY, "scripts/build_dynamic.py"]

    elif action == "add_branch":
        if branch_id is None:
            output = "ERROR: Branch ID is required (e.g., 3).\n"
            return render_template_string(
                HTML, output=output, root=str(ROOT),
                branch_id=request.form.get("branch_id", ""),
                only_devices=only_devices,
                drift_only=drift_only,
                drift_active=drift_active,
                nat_target=nat_target,
            )
        cmd = [PY, "scripts/add_branch.py", "--id", str(branch_id)]

    elif action == "seed_all":
        # Generate seed for all branches in topology.yaml (and optionally HQ/S-WAN if you enabled those flags in seed_gen.py)
        cmd = [PY, "scripts/seed_gen.py"]

    elif action == "seed_one":
        if branch_id is None:
            output = "ERROR: Branch ID is required for seed_one (e.g., 3).\n"
            return render_template_string(
                HTML, output=output, root=str(ROOT),
                branch_id=request.form.get("branch_id", ""),
                only_devices=only_devices,
                drift_only=drift_only,
                drift_active=drift_active,
                nat_target=nat_target,
            )
        cmd = [PY, "scripts/seed_gen.py", "--only-branch", str(branch_id)]

    # ----------------------------
    # Render / Push
    # ----------------------------
    elif action == "render":
        cmd = [PY, "scripts/render.py"]

    elif action == "push_router":
        cmd = [PY, "scripts/push.py", "--role", "router"]

    elif action == "push_switch":
        cmd = [PY, "scripts/push.py", "--role", "switch"]

    elif action == "push_only":
        if not only_devices:
            output = "ERROR: Provide device names for --only (e.g., R-B3,S-B3).\n"
            return render_template_string(
                HTML, output=output, root=str(ROOT),
                branch_id=request.form.get("branch_id", ""),
                only_devices=only_devices,
                drift_only=drift_only,
                drift_active=drift_active,
                nat_target=nat_target,
            )
        cmd = [PY, "scripts/push.py", "--only", only_devices]

    # ----------------------------
    # Validation / Evidence
    # ----------------------------
    elif action == "audit":
        cmd = [PY, "scripts/audit.py"]

    elif action == "test":
        cmd = [PY, "scripts/test_harness.py"]

    elif action == "drift":
        cmd = [PY, "scripts/drift.py"]
        if drift_only:
            cmd += ["--only", drift_only]
        if drift_active:
            cmd += ["--active"]
            if nat_target:
                cmd += ["--nat-target", nat_target]

    # ----------------------------
    # Rollback
    # ----------------------------
    elif action == "deconfig_safe":
        cmd = [PY, "scripts/deconfigure.py", "--mode", "safe", "--role", "all"]

    elif action == "deconfig_full":
        cmd = [PY, "scripts/deconfigure.py", "--mode", "full", "--role", "all"]

    else:
        output = f"ERROR: Unknown action: {action}\n"
        return render_template_string(
            HTML, output=output, root=str(ROOT),
            branch_id=request.form.get("branch_id", ""),
            only_devices=only_devices,
            drift_only=drift_only,
            drift_active=drift_active,
            nat_target=nat_target,
        )

    output = run_cmd(cmd)

    return render_template_string(
        HTML,
        output=output,
        root=str(ROOT),
        branch_id=request.form.get("branch_id", ""),
        only_devices=only_devices,
        drift_only=drift_only,
        drift_active=drift_active,
        nat_target=nat_target,
    )


if __name__ == "__main__":
    # Install: pip install flask
    # Run:     python3 scripts/dashboard.py
    # Open:    http://127.0.0.1:5000
    app.run(host="127.0.0.1", port=5000, debug=False)

