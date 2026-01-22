from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Dict, List

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent
OUT_SEED_DIR = BASE_DIR / "out" / "seed"


def load_yaml(path: Path) -> Dict[str, Any]:
    return yaml.safe_load(path.read_text(encoding="utf-8")) or {}


def dump_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text.strip() + "\n", encoding="utf-8")


def site_list_from_topology(topology: Dict[str, Any]) -> List[int]:
    """
    Return sorted branch numbers. HQ is implicit (index 0).
    """
    branches = topology.get("branches", []) or []
    branches = sorted({int(x) for x in branches})
    return branches


def mgmt_router_ip(branch_n: int) -> str:
    # Seed router MGMT LAN in VRF MGMT
    # HQ uses branch_n=0 => 10.99.0.1
    return f"10.99.{branch_n}.1"


def mgmt_switch_ip(branch_n: int) -> str:
    return f"10.99.{branch_n}.11"


def mgmt_wan_ip(branch_n: int) -> str:
    # Seed MGMT WAN (VRF MGMT) uses 10.99.255.(branch_n+1)
    return f"10.99.255.{branch_n + 1}"


def router_seed_config(
    hostname: str,
    branch_n: int,
    username: str,
    password: str,
    enable_secret: str,
    domain: str = "retail.local",
    lan_phy: str = "FastEthernet0/0",
    wan_phy: str = "GigabitEthernet5/0",
) -> str:
    """
    Seed router config:
    - VRF MGMT with RD
    - SSH local user
    - MGMT LAN subif Fa0/0.99 in VRF MGMT (10.99.<n>.1/24)
    - MGMT WAN subif Gi5/0.99 in VRF MGMT (10.99.255.<n+1>/24)
    - OSPF 99 vrf MGMT (neighbors via Gi5/0.99)
    """
    lan_ip = mgmt_router_ip(branch_n)
    wan_ip = mgmt_wan_ip(branch_n)

    cfg = f"""
conf t
hostname {hostname}
no ip domain-lookup

! --- MGMT VRF ---
ip vrf MGMT
 rd 99:99

! --- SSH enable ---
ip domain-name {domain}
username {username} privilege 15 secret {password}
enable secret {enable_secret}
crypto key generate rsa modulus 2048
ip ssh version 2

line vty 0 4
 login local
 transport input ssh
 exec-timeout 10 0
!

! --- Ensure physical ports are up ---
interface {lan_phy}
 no shutdown
!
interface {wan_phy}
 no shutdown
!

! --- MGMT LAN (to access switch VLAN 99) ---
interface {lan_phy}.99
 encapsulation dot1Q 99
 ip vrf forwarding MGMT
 ip address {lan_ip} 255.255.255.0
 no shutdown

! --- MGMT WAN (to S-WAN trunk VLAN 99) ---
interface {wan_phy}.99
 encapsulation dot1Q 99
 ip vrf forwarding MGMT
 ip address {wan_ip} 255.255.255.0
 no shutdown

! --- OSPF in VRF MGMT ---
router ospf 99 vrf MGMT
 router-id {wan_ip}
 passive-interface default
 no passive-interface {wan_phy}.99
 network 10.99.255.0 0.0.0.255 area 0
 network 10.99.{branch_n}.0   0.0.0.255 area 0

end
wr mem
"""
    return cfg


def switch_seed_config(
    hostname: str,
    branch_n: int,
    username: str,
    password: str,
    domain: str = "retail.local",
    trunk_to_router: str = "FastEthernet4/0",
) -> str:
    """
    Seed switch config:
    - VLAN 99 + SVI 10.99.<n>.11/24
    - default-gateway 10.99.<n>.1
    - trunk to router (Fa4/0)
    - SSH local user
    """
    ip_ = mgmt_switch_ip(branch_n)
    gw = mgmt_router_ip(branch_n)

    cfg = f"""
conf t
hostname {hostname}
no ip domain-lookup

vlan 99
 name MGMT

! Port to router (trunk carrying VLAN 99)
interface {trunk_to_router}
 switchport mode trunk
 no shutdown

interface vlan 99
 ip address {ip_} 255.255.255.0
 no shutdown

ip default-gateway {gw}

! SSH
ip domain-name {domain}
username {username} privilege 15 secret {password}
crypto key generate rsa modulus 2048
ip ssh version 2

line vty 0 4
 login local
 transport input ssh
 exec-timeout 10 0

end
wr mem
"""
    return cfg


def swan_seed_config(hostname: str = "S-WAN", trunk_ports: List[str] | None = None) -> str:
    """
    Seed S-WAN:
    - VLAN 99 exists
    - ports to routers are trunks
    IMPORTANT: DO NOT restrict allowed VLAN to 99 only, because your services WAN uses native/untagged.
    So we keep it permissive (no allowed-vlan line).
    """
    trunk_ports = trunk_ports or ["FastEthernet4/0", "FastEthernet4/1", "FastEthernet4/2", "FastEthernet4/3"]

    ports_cfg = "\n".join(
        [f"interface {p}\n switchport mode trunk\n no shutdown\n" for p in trunk_ports]
    )

    cfg = f"""
conf t
hostname {hostname}
no ip domain-lookup

vlan 99
 name MGMT-WAN

! Trunks to all routers (keep native VLAN permissive for WAN underlay)
{ports_cfg}

end
wr mem
"""
    return cfg


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate seed configs (HQ + branches) from topology.yaml")
    ap.add_argument("--topology", default="topology.yaml", help="Topology file defining branches")
    ap.add_argument("--out", default=str(OUT_SEED_DIR), help="Output directory for seed configs")
    ap.add_argument("--only-branch", type=int, default=-1, help="Generate seed only for this branch number (e.g., 3 => B3). HQ not included.")
    ap.add_argument("--include-hq", action="store_true", help="Also generate HQ seed (R-HQ/S-HQ)")
    ap.add_argument("--include-swan", action="store_true", help="Also generate S-WAN seed")
    args = ap.parse_args()

    out_dir = Path(args.out)
    top = load_yaml(BASE_DIR / args.topology)

    common = top.get("common", {}) or {}
    username = str(common.get("username", "admin"))
    password = str(common.get("password", "cisco123"))
    enable_secret = str(common.get("enable_secret", password))

    branches = site_list_from_topology(top)

    # Decide which branches to generate
    gen_branches: List[int] = []
    if args.only_branch >= 1:
        gen_branches = [args.only_branch]
    else:
        gen_branches = branches

    # Optionally include HQ
    if args.include_hq:
        dump_text(out_dir / "R-HQ_seed.cfg", router_seed_config("R-HQ", 0, username, password, enable_secret))
        dump_text(out_dir / "S-HQ_seed.cfg", switch_seed_config("S-HQ", 0, username, password))
        print(f"Wrote: {out_dir / 'R-HQ_seed.cfg'}")
        print(f"Wrote: {out_dir / 'S-HQ_seed.cfg'}")

    # Branch seeds
    for b in gen_branches:
        dump_text(out_dir / f"R-B{b}_seed.cfg", router_seed_config(f"R-B{b}", b, username, password, enable_secret))
        dump_text(out_dir / f"S-B{b}_seed.cfg", switch_seed_config(f"S-B{b}", b, username, password))
        print(f"Wrote: {out_dir / f'R-B{b}_seed.cfg'}")
        print(f"Wrote: {out_dir / f'S-B{b}_seed.cfg'}")

    # Optional S-WAN seed
    if args.include_swan:
        dump_text(out_dir / "S-WAN_seed.cfg", swan_seed_config())
        print(f"Wrote: {out_dir / 'S-WAN_seed.cfg'}")


if __name__ == "__main__":
    main()

