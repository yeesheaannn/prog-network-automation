from __future__ import annotations

import argparse
import time
from typing import Any, Dict, List, Optional, Set

from common import BASE_DIR, CONFIG_DIR, connect_device, load_yaml, parse_cfg_lines


def safe_save(conn) -> str:
    """
    Save config robustly across IOS variants.
    - Handles NVRAM busy by retrying
    - Handles interactive prompts by pressing ENTER automatically
    """
    def needs_enter(s: str) -> bool:
        s = (s or "").lower()
        return ("destination filename" in s) or ("[confirm]" in s) or ("confirm" in s)

    out = conn.send_command_timing("write memory")
    if needs_enter(out):
        out += conn.send_command_timing("\n")

    low = out.lower()
    if ("busy" not in low) and ("failed" not in low) and ("error" not in low):
        return out

    for _ in range(3):
        time.sleep(3)
        chunk = conn.send_command_timing("write memory")
        out += "\n" + chunk
        if needs_enter(chunk):
            out += conn.send_command_timing("\n")

        low = out.lower()
        if ("busy" not in low) and ("failed" not in low) and ("error" not in low):
            return out

    chunk = conn.send_command_timing("copy running-config startup-config")
    out += "\n" + chunk
    if needs_enter(chunk):
        out += conn.send_command_timing("\n")

    return out


def parse_only_list(s: Optional[str]) -> Optional[Set[str]]:
    if not s:
        return None
    names = [x.strip() for x in s.split(",") if x.strip()]
    return set(names) if names else None


def nat_deny_line(local_sum: str, local_wc: str, remote_sum: str, remote_wc: str) -> str:
    return f"deny ip {local_sum} {local_wc} {remote_sum} {remote_wc}"


def build_hq_ipsec_patch_cmds(common: Dict[str, Any], sites: Dict[str, Any]) -> List[str]:
    """
    Build *only* HQ patch commands for IPsec + NAT exemption based on sites.yaml:
    - ensure ISAKMP policy 10 exists (idempotent)
    - ensure transform-set TS exists (idempotent)
    - ensure isakmp keys for each peer exist
    - ensure VPN_* ACLs exist (recreate cleanly)
    - ensure crypto map CMAP sequences exist (recreate cleanly)
    - rebuild NAT_INSIDE so denies are ordered before permit
    - ensure crypto map applied on Gi5/0 (services WAN)
    """
    hq = sites["HQ"]
    psk = str(common.get("ipsec_psk", ""))

    local_sum = str(hq["site_summary"])
    local_wc = str(hq["site_summary_wc"])

    peers = list(hq.get("ipsec_peers") or [])
    if not peers:
        # Nothing to patch
        return []

    cmds: List[str] = []

    # 1) Ensure global IPsec objects exist (idempotent)
    cmds += [
        "crypto isakmp policy 10",
        "encr aes",
        "hash sha256",
        "authentication pre-share",
        "group 14",
        "lifetime 86400",
        "exit",
        "crypto ipsec transform-set TS esp-aes esp-sha-hmac",
        "mode tunnel",
        "exit",
    ]

    # 2) Ensure isakmp keys + VPN ACLs + crypto map entries for ALL peers
    for p in peers:
        peer_ip = str(p["peer_wan_ip"])
        seq = int(p["seq"])
        acl_name = str(p["acl_name"])
        remote_sum = str(p["remote_summary"])
        remote_wc = str(p["remote_wc"])

        if psk:
            cmds.append(f"crypto isakmp key {psk} address {peer_ip}")

        # Recreate ACL cleanly (safe + deterministic)
        cmds += [
            f"no ip access-list extended {acl_name}",
            f"ip access-list extended {acl_name}",
            f"permit ip {local_sum} {local_wc} {remote_sum} {remote_wc}",
            "exit",
        ]

        # Recreate crypto map sequence cleanly (safe + deterministic)
        cmds += [
            f"no crypto map CMAP {seq}",
            f"crypto map CMAP {seq} ipsec-isakmp",
            f"set peer {peer_ip}",
            "set transform-set TS",
            "set pfs group14",
            f"match address {acl_name}",
            "exit",
        ]

    # 3) Rebuild NAT_INSIDE so denies are guaranteed before permit
    deny_lines = []
    for p in peers:
        deny_lines.append(nat_deny_line(local_sum, local_wc, str(p["remote_summary"]), str(p["remote_wc"])))

    cmds += [
        "no ip access-list extended NAT_INSIDE",
        "ip access-list extended NAT_INSIDE",
    ]
    cmds += deny_lines
    cmds += [
        f"permit ip {local_sum} {local_wc} any",
        "exit",
    ]

    # 4) Ensure crypto map applied on services WAN (Gi5/0 native)
    cmds += [
        "interface GigabitEthernet5/0",
        "crypto map CMAP",
        "exit",
    ]

    return cmds


def push_config_lines(conn, cfg_lines: List[str]) -> str:
    # Robust push for older IOS/IOSvL2:
    out = conn.send_config_set(
        cfg_lines,
        cmd_verify=False,
        exit_config_mode=False,
        delay_factor=3,
    )
    out += conn.send_command_timing("end")
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description="Push rendered configs to devices via OOB SSH")
    ap.add_argument("--role", choices=["router", "switch", "all"], default="all")
    ap.add_argument(
        "--only",
        help="Comma-separated device names to push (e.g., R-B3,S-B3). If provided, overrides --role selection.",
        default="",
    )
    ap.add_argument(
        "--no-hq-ipsec-patch",
        action="store_true",
        help="Disable automatic HQ IPsec patch when pushing any branch router.",
    )
    args = ap.parse_args()

    inv = load_yaml(BASE_DIR / "inventory.yaml")["devices"]
    sites_yaml = load_yaml(BASE_DIR / "sites.yaml")
    common = sites_yaml["common"]
    sites = sites_yaml["sites"]

    username = common["username"]
    password = common["password"]
    secret = common.get("enable_secret", password)

    if not CONFIG_DIR.exists():
        raise SystemExit("No rendered configs found. Run: python3 scripts/render.py")

    only_set = parse_only_list(args.only)

    # Determine which devices we will push configs to
    devices_order = [
        (name, meta) for name, meta in inv.items() if meta.get("role") == "router"
    ] + [
        (name, meta) for name, meta in inv.items() if meta.get("role") == "switch"
    ]

    # Track whether we pushed any branch router; if so, patch HQ IPsec automatically
    pushed_branch_router = False

    for name, meta in devices_order:
        role = meta.get("role", "")
        if only_set is not None and name not in only_set:
            continue
        if only_set is None:
            if args.role != "all" and role != args.role:
                continue

        cfg_path = CONFIG_DIR / f"{name}.cfg"
        if not cfg_path.exists():
            print(f"Skipping {name}: no config file {cfg_path}")
            continue

        cfg_text = cfg_path.read_text(encoding="utf-8")
        cfg_lines = parse_cfg_lines(cfg_text)

        print(f"\n=== PUSH {name} ({role}) @ {meta['host']} ===")
        conn = None
        try:
            conn = connect_device(
                host=str(meta["host"]),
                device_type=str(meta.get("device_type", "cisco_ios")),
                username=username,
                password=password,
                secret=secret,
            )

            out = push_config_lines(conn, cfg_lines)
            out += "\n\n=== SAVE ===\n" + safe_save(conn)
            print(out)

        finally:
            if conn:
                conn.disconnect()

        # If we pushed a branch router, later we patch HQ
        if role == "router" and name.startswith("R-B"):
            pushed_branch_router = True

    # -----------------------------
    # Automatic HQ patch:
    # If any branch router was pushed, patch HQ IPsec/NAT exemption based on sites.yaml.
    # This avoids re-pushing full HQ rendered config.
    # -----------------------------
    if (not args.no_hq_ipsec_patch) and pushed_branch_router:
        hq = inv.get("R-HQ")
        if not hq:
            print("\n[WARN] R-HQ not found in inventory; skipping HQ IPsec patch.")
            return

        print(f"\n=== HQ IPSEC PATCH (AUTO) R-HQ @ {hq['host']} ===")

        patch_cmds = build_hq_ipsec_patch_cmds(common, sites)
        if not patch_cmds:
            print("[INFO] No HQ peers in sites.yaml; nothing to patch.")
            return

        conn = None
        try:
            conn = connect_device(
                host=str(hq["host"]),
                device_type=str(hq.get("device_type", "cisco_ios")),
                username=username,
                password=password,
                secret=secret,
            )
            out = conn.send_config_set(
                patch_cmds,
                cmd_verify=False,
                exit_config_mode=False,
                delay_factor=3,
            )
            out += "\n" + conn.send_command_timing("end")
            out += "\n\n=== SAVE ===\n" + safe_save(conn)
            print(out)
        finally:
            if conn:
                conn.disconnect()


if __name__ == "__main__":
    main()

