from __future__ import annotations

import argparse
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

from common import BASE_DIR, connect_device, load_yaml


def safe_save(conn) -> str:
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


def find_hq_peer_for_branch(hq_site: Dict[str, Any], branch_id: int) -> Dict[str, Any]:
    target_acl = f"VPN_B{branch_id}"
    for p in (hq_site.get("ipsec_peers") or []):
        if str(p.get("acl_name", "")).upper() == target_acl:
            return p
    raise KeyError(f"HQ ipsec_peers does not contain {target_acl}. Regenerate sites.yaml first.")


def nat_deny_line(local_sum: str, local_wc: str, remote_sum: str, remote_wc: str) -> str:
    return f"deny ip {local_sum} {local_wc} {remote_sum} {remote_wc}"


def build_hq_patch_cmds(common: Dict[str, Any], sites: Dict[str, Any], branch_id: int) -> List[str]:
    """
    Build only the incremental commands needed on R-HQ:
    - add new ISAKMP key for branch peer
    - add VPN_Bn ACL
    - add crypto map CMAP sequence for branch
    - rebuild NAT_INSIDE with denies for all branches + permit any
    """
    psk = str(common.get("ipsec_psk", ""))
    hq = sites["HQ"]

    bkey = f"B{branch_id}"
    if bkey not in sites:
        raise KeyError(f"Missing site {bkey} in sites.yaml. Did you run build_dynamic.py after adding the branch?")

    branch_site = sites[bkey]

    # From generated model: HQ local summary is 10.10.0.0/16 with wildcard 0.0.255.255
    local_sum = str(hq["site_summary"])
    local_wc = str(hq["site_summary_wc"])

    remote_sum = str(branch_site["site_summary"])
    remote_wc = str(branch_site["site_summary_wc"])

    # Peer definition for this branch (HQ side)
    peer = find_hq_peer_for_branch(hq, branch_id)
    peer_ip = str(peer["peer_wan_ip"])
    seq = int(peer["seq"])
    acl_name = str(peer["acl_name"])

    # Build NAT_INSIDE deny lines for ALL HQ peers (ensures exemptions stay correct)
    deny_lines = []
    for pp in (hq.get("ipsec_peers") or []):
        # Each pp holds remote_summary/remote_wc for that branch
        deny_lines.append(nat_deny_line(local_sum, local_wc, str(pp["remote_summary"]), str(pp["remote_wc"])))

    cmds: List[str] = []

    # 1) ISAKMP key for new peer (idempotent: re-adding same line is typically safe)
    if psk:
        cmds.append(f"crypto isakmp key {psk} address {peer_ip}")

    # 2) VPN ACL for this branch (recreate cleanly)
    cmds += [
        f"no ip access-list extended {acl_name}",
        f"ip access-list extended {acl_name}",
        f"permit ip {local_sum} {local_wc} {remote_sum} {remote_wc}",
        "exit",
    ]

    # 3) Crypto map entry for this branch (recreate sequence cleanly)
    cmds += [
        f"no crypto map CMAP {seq}",
        f"crypto map CMAP {seq} ipsec-isakmp",
        f"set peer {peer_ip}",
        "set transform-set TS",
        "set pfs group14",
        f"match address {acl_name}",
        "exit",
    ]

    # 4) Rebuild NAT_INSIDE so denies are guaranteed before permit
    cmds += [
        "no ip access-list extended NAT_INSIDE",
        "ip access-list extended NAT_INSIDE",
    ]
    cmds += deny_lines
    cmds += [
        f"permit ip {local_sum} {local_wc} any",
        "exit",
    ]

    # 5) Ensure crypto map applied on WAN underlay (Gi5/0)
    cmds += [
        "interface GigabitEthernet5/0",
        "crypto map CMAP",
        "exit",
    ]

    return cmds


def main() -> None:
    ap = argparse.ArgumentParser(description="Patch R-HQ with only the incremental IPsec+NAT exemption for a new branch")
    ap.add_argument("--id", type=int, required=True, help="Branch number, e.g. 3 for B3")
    ap.add_argument("--apply", action="store_true", help="Actually apply changes. Without this flag, prints the commands only.")
    args = ap.parse_args()

    if args.id < 1:
        raise SystemExit("Branch id must be >= 1 (B1, B2, B3...).")

    inv = load_yaml(BASE_DIR / "inventory.yaml")["devices"]
    sites_yaml = load_yaml(BASE_DIR / "sites.yaml")
    common = sites_yaml["common"]
    sites = sites_yaml["sites"]

    hq_meta = inv.get("R-HQ")
    if not hq_meta:
        raise SystemExit("inventory.yaml does not contain R-HQ")

    username = common["username"]
    password = common["password"]
    secret = common.get("enable_secret", password)

    cmds = build_hq_patch_cmds(common, sites, args.id)

    print("\n=== HQ PATCH COMMANDS (preview) ===")
    for c in cmds:
        print(c)

    if not args.apply:
        print("\nDry-run only. Re-run with --apply to push these commands to R-HQ.")
        return

    print(f"\n=== APPLYING PATCH TO R-HQ @ {hq_meta['host']} ===")
    conn = None
    try:
        conn = connect_device(
            host=str(hq_meta["host"]),
            device_type=str(hq_meta.get("device_type", "cisco_ios")),
            username=username,
            password=password,
            secret=secret,
        )
        out = conn.send_config_set(cmds, cmd_verify=False, exit_config_mode=True, delay_factor=3)
        out += "\n\n=== SAVE ===\n" + safe_save(conn)
        print(out)
    finally:
        if conn:
            conn.disconnect()


if __name__ == "__main__":
    main()

