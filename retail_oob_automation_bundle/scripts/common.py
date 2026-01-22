from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Dict, List
import re

import yaml
from netmiko import ConnectHandler
from netmiko.exceptions import ReadTimeout

BASE_DIR = Path(__file__).resolve().parent.parent
OUT_DIR = BASE_DIR / "out"
CONFIG_DIR = OUT_DIR / "configs"
EVIDENCE_DIR = OUT_DIR / "evidence"
BASELINE_DIR = OUT_DIR / "baseline"


def load_yaml(path: Path) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def save_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def read_text(path: Path) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def parse_cfg_lines(cfg_text: str) -> List[str]:
    lines: List[str] = []
    for raw in cfg_text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("!"):
            continue
        if line.startswith("#"):
            continue
        # Never push "end" as part of config set
        if line.lower() == "end":
            continue
        lines.append(line)
    return lines



def connect_device(host: str, device_type: str, username: str, password: str, secret: str | None = None):
    Path("out/logs").mkdir(parents=True, exist_ok=True)

    params = {
        "device_type": device_type,
        "host": host,
        "username": username,
        "password": password,
        "secret": secret or password,

        # Make Netmiko tolerant for slow / old IOS
        "fast_cli": False,
        "global_delay_factor": 6,

        # Timeouts
        "conn_timeout": 30,
        "banner_timeout": 60,
        "auth_timeout": 60,
        "timeout": 60,

        # Debug log
        "session_log": f"out/logs/netmiko_{host}.log",
    }

    try:
        conn = ConnectHandler(**params)
    except ReadTimeout:
        # Retry once with slower pacing
        params["global_delay_factor"] = 10
        params["banner_timeout"] = 180
        params["auth_timeout"] = 180
        params["timeout"] = 180
        time.sleep(2)
        conn = ConnectHandler(**params)

    # Flush banner / initial output
    conn.write_channel("\n")
    conn.read_channel()

    # Enter enable mode
    conn.enable()

    # Disable paging safely (timing-based)
    conn.send_command_timing("terminal length 0")

    return conn



def device_to_site(device_name: str) -> str:
    n = (device_name or "").strip().upper()

    # Routers
    if n == "R-HQ":
        return "HQ"
    m = re.match(r"R-B(\d+)$", n)
    if m:
        return f"B{m.group(1)}"

    # Switches
    if n in {"S-HQ", "S-HQ1", "S-HQ2"}:
        return "HQ"
    m = re.match(r"S-B(\d+)$", n)
    if m:
        return f"B{m.group(1)}"

    # Seed / out-of-band devices
    if n in {"S-WAN", "S-MGMT"}:
        return "MGMT"

    return "UNKNOWN"

