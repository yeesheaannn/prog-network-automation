from __future__ import annotations

import argparse
import time
from typing import Any, Dict, List, Tuple

from common import BASE_DIR, connect_device, load_yaml, device_to_site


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


def uniq_keep_order(cmds: List[str]) -> List[str]:
    seen = set()
    out: List[str] = []
    for c in cmds:
        c = (c or "").strip()
        if not c or c.startswith("!"):
            continue
        if c not in seen:
            out.append(c)
            seen.add(c)
    return out


def build_router_deconfig(
    common: Dict[str, Any],
    site: Dict[str, Any],
    dev: Dict[str, Any],
    mode: str,
) -> List[str]:
    """
    Remove services config (ACL/NAT/IPsec/OSPF + ROAS subifs) while preserving
    management reachability in safe mode.
    """
    wan_if = str(dev["wan_if"])
    lan_if = str(dev["lan_trunk_if"])

    ospf_pid = int(common["ospf_process"])
    nat_on = bool(common.get("nat_overload", False))
    ipsec_on = bool(common.get("ipsec_enable", False))
    ipsec_psk = str(common.get("ipsec_psk", ""))

    # Treat VLAN 99 as management by convention; keep it in safe mode.
    mgmt_vlan = int(common.get("mgmt_vlan", 99))

    cmds: List[str] = []

    # --- Detach crypto map from WAN interface first (safe even if absent) ---
    if ipsec_on:
        cmds += [
            f"interface {wan_if}",
            "no crypto map CMAP",
            "exit",
        ]

    # --- NAT outside marker on WAN interface ---
    if nat_on:
        cmds += [
            f"interface {wan_if}",
            "no ip nat outside",
            "exit",
        ]

    # --- Remove NAT overload + NAT ACL ---
    if nat_on:
        cmds += [
            f"no ip nat inside source list NAT_INSIDE interface {wan_if} overload",
            "no ip access-list extended NAT_INSIDE",
        ]

    # --- Remove demo ACLs used on VLAN subinterfaces ---
    cmds += [
        "no ip access-list extended GUEST_IN",
        "no ip access-list extended POS_IN",
    ]

    # --- Remove IPsec (global objects + per-peer) ---
    if ipsec_on:
        for peer in site.get("ipsec_peers", []) or []:
            peer_ip = str(peer["peer_wan_ip"])
            acl_name = str(peer["acl_name"])
            if ipsec_psk:
                cmds.append(f"no crypto isakmp key {ipsec_psk} address {peer_ip}")
            cmds.append(f"no ip access-list extended {acl_name}")

        cmds += [
            "no crypto map CMAP",
            "no crypto ipsec transform-set TS",
            "no crypto isakmp policy 10",
        ]

    # --- Remove optional simulated Internet loopback (if used) ---
    cmds.append("no interface Loopback100")

    # --- Remove ROAS subinterfaces on LAN trunk ---
    for v in site.get("vlans", []) or []:
        vid = int(v["id"])
        if mode == "safe" and vid == mgmt_vlan:
            if nat_on:
                cmds += [
                    f"interface {lan_if}.{vid}",
                    "no ip nat inside",
                    "no ip access-group GUEST_IN in",
                    "no ip access-group POS_IN in",
                    "exit",
                ]
            continue
        cmds.append(f"no interface {lan_if}.{vid}")

    # --- Remove OSPF only in full mode ---
    if mode == "full":
        cmds.append(f"no router ospf {ospf_pid}")

    return uniq_keep_order(cmds)


def build_switch_deconfig(
    common: Dict[str, Any],
    sw_vars: Dict[str, Any],
    dev_name: str,
    mode: str,
) -> List[str]:
    """
    Switch deconfig (no S-WAN logic, no port-channel).
    Safe mode keeps VLAN 99 and (optionally) SVI so you don't lose management.
    Full mode removes VLANs/SVI/default-gateway (likely breaks remote SSH).
    """
    sw_common = sw_vars.get("common", {})
    sw = sw_vars.get("switches", {}).get(dev_name, {})

    mgmt_vlan = int(sw_common.get("mgmt_vlan", 99))

    cmds: List[str] = []

    # Trunk to router
    trunk = sw.get("trunk_to_router")
    if trunk:
        allowed_safe = str(mgmt_vlan)
        cmds += [
            f"interface {trunk}",
            "switchport mode trunk",
            (f"switchport trunk allowed vlan {allowed_safe}"
             if mode == "safe" else "no switchport trunk allowed vlan"),
            "no shutdown",
            "exit",
        ]

    # PC port at HQ (Fa4/15)
    pc_port = sw.get("pc_port") or ("Fa4/15" if dev_name in ("S-HQ", "S-HQ1", "S-HQ2") else None)
    if pc_port:
        if mode == "safe":
            cmds += [
                f"interface {pc_port}",
                "switchport mode access",
                f"switchport access vlan {mgmt_vlan}",
                "spanning-tree portfast",
                "no shutdown",
                "exit",
            ]
        else:
            cmds += [
                f"interface {pc_port}",
                "switchport mode access",
                "switchport access vlan 1",
                "spanning-tree portfast",
                "no shutdown",
                "exit",
            ]

    # Access port ranges (if defined)
    for key in ("staff_ports", "pos_ports", "guest_ports", "mgmt_access_ports"):
        rng = sw.get(key)
        if rng:
            cmds += [
                f"interface range {rng}",
                "switchport mode access",
                ("switchport access vlan 1"
                 if mode == "full"
                 else (f"switchport access vlan {mgmt_vlan}" if key == "mgmt_access_ports" else "switchport access vlan 1")),
                "spanning-tree portfast",
                "no shutdown",
                "exit",
            ]

    # Management SVI
    if mode == "full":
        cmds += [
            f"interface vlan {mgmt_vlan}",
            "shutdown",
            "no ip address",
            "exit",
            "no ip default-gateway",
        ]

    # Remove VLANs (keep mgmt vlan in safe mode)
    extra_vlans = sw_common.get("extra_vlans") or [{"id": 10}, {"id": 20}, {"id": 30}]
    for v in extra_vlans:
        vid = int(v["id"])
        cmds.append(f"no vlan {vid}")

    if mode == "full":
        cmds.append(f"no vlan {mgmt_vlan}")

    return uniq_keep_order(cmds)


def device_sort_key(name: str, role: str) -> Tuple[int, int, str]:
    """
    Order to reduce chance of cutting off connectivity mid-run:
    - routers first, then switches
    - branches first, HQ last
    """
    n = name.upper()
    is_hq = 1 if ("HQ" in n) else 0
    role_w = 0 if role == "router" else 1
    return (role_w, is_hq, n)


def main() -> None:
    ap = argparse.ArgumentParser(description="Deconfigure services (ACL/NAT/IPsec/OSPF/ROAS) via SSH")
    ap.add_argument("--role", choices=["router", "switch", "all"], default="all")
    ap.add_argument(
        "--mode",
        choices=["safe", "full"],
        default="safe",
        help="safe keeps MGMT reachability; full removes OSPF/VLAN99 SVIs/subifs and may break SSH",
    )
    args = ap.parse_args()

    inv = load_yaml(BASE_DIR / "inventory.yaml")["devices"]
    sites_yaml = load_yaml(BASE_DIR / "sites.yaml")
    common = sites_yaml["common"]
    sites = sites_yaml["sites"]

    # switch_vars.yaml optional
    try:
        sw_vars = load_yaml(BASE_DIR / "switch_vars.yaml")
    except Exception:
        sw_vars = {"common": {}, "switches": {}}

    username = common["username"]
    password = common["password"]
    secret = common.get("enable_secret", password)

    # Device ordering
    items: List[Tuple[str, Dict[str, Any]]] = []
    for name, meta in inv.items():
        role = meta.get("role")
        if args.role != "all" and role != args.role:
            continue
        items.append((name, meta))

    items.sort(key=lambda x: device_sort_key(x[0], str(x[1].get("role"))))

    for name, meta in items:
        role = str(meta.get("role"))
        host = str(meta["host"])
        device_type = str(meta.get("device_type", "cisco_ios"))

        print(f"\n=== DECONFIG {name} ({role}) @ {host} | mode={args.mode} ===")

        conn = None
        try:
            conn = connect_device(
                host=host,
                device_type=device_type,
                username=username,
                password=password,
                secret=secret,
            )

            if role == "router":
                site_name = device_to_site(name)  # R-HQ -> HQ, R-B1 -> B1, etc.
                site = sites[site_name]
                cmds = build_router_deconfig(common, site, meta, args.mode)
            elif role == "switch":
                cmds = build_switch_deconfig(common, sw_vars, name, args.mode)
            else:
                print(f"Skipping {name}: unknown role {role}")
                continue

            if not cmds:
                print(f"Nothing to remove for {name}")
                continue

            # Critical: avoid prompt-detection issues on IOS sims
            out = conn.send_config_set(
                cmds,
                cmd_verify=False,
                exit_config_mode=False,
                delay_factor=3,
            )
            out += "\n" + conn.send_command_timing("\n")
            out += "\n" + conn.send_command_timing("end\n")

            out += "\n\n=== SAVE ===\n" + safe_save(conn)
            print(out)

        finally:
            if conn:
                conn.disconnect()


if __name__ == "__main__":
    main()

