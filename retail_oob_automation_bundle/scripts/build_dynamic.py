from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Dict, List

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent


def dump_yaml(path: Path, data: Any) -> None:
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")


def site_octet(idx: int) -> int:
    return 10 + idx  # HQ=10, B1=11, B3=13


def router_id(idx: int) -> str:
    x = idx + 1
    return f"{x}.{x}.{x}.{x}"


def wan_ip(idx: int) -> str:
    return f"172.16.99.{idx + 1}"  # HQ=.1, B1=.2, B3=.4


def mgmt_router_ip(branch_n: int) -> str:
    return f"10.99.{branch_n}.1"


def mgmt_switch_ip(branch_n: int) -> str:
    return f"10.99.{branch_n}.11"


def build_sites(top: Dict[str, Any]) -> Dict[str, Any]:
    common = {**top["common"], **top["services"]}
    branches: List[int] = sorted(set(top.get("branches", [])))

    sites: Dict[str, Any] = {}

    # HQ fixed (idx=0)
    sites["HQ"] = {
        "hostname": "R-HQ",
        "router_id": router_id(0),
        "site_summary": "10.10.0.0",
        "site_summary_wc": "0.0.255.255",
        "wan_ip": wan_ip(0),
        "wan_mask": "255.255.255.0",
        "wan_net": "172.16.99.0",
        "wan_wc": "0.0.0.255",
        "vlans": [
            {"id": 10, "name": "STAFF", "gw": "10.10.10.1"},
            {"id": 20, "name": "POS", "gw": "10.10.20.1", "acl_in": "POS_IN"},
            {"id": 30, "name": "GUEST", "gw": "10.10.30.1", "acl_in": "GUEST_IN"},
        ],
        "ipsec_peers": [],
    }

    # Branches
    for b in branches:
        idx = b
        oct_ = site_octet(idx)
        sites[f"B{b}"] = {
            "hostname": f"R-B{b}",
            "router_id": router_id(idx),
            "site_summary": f"10.{oct_}.0.0",
            "site_summary_wc": "0.0.255.255",
            "wan_ip": wan_ip(idx),
            "wan_mask": "255.255.255.0",
            "wan_net": "172.16.99.0",
            "wan_wc": "0.0.0.255",
            "vlans": [
                {"id": 10, "name": "STAFF", "gw": f"10.{oct_}.10.1"},
                {"id": 20, "name": "POS", "gw": f"10.{oct_}.20.1", "acl_in": "POS_IN"},
                {"id": 30, "name": "GUEST", "gw": f"10.{oct_}.30.1", "acl_in": "GUEST_IN"},
            ],
            "ipsec_peers": [
                {
                    "peer_wan_ip": wan_ip(0),
                    "remote_summary": "10.10.0.0",
                    "remote_wc": "0.0.255.255",
                    "seq": 10,
                    "acl_name": "VPN_HQ",
                }
            ],
        }

    # HQ peers to all branches
    seq = 10
    for b in branches:
        idx = b
        oct_ = site_octet(idx)
        sites["HQ"]["ipsec_peers"].append(
            {
                "peer_wan_ip": wan_ip(idx),
                "remote_summary": f"10.{oct_}.0.0",
                "remote_wc": "0.0.255.255",
                "seq": seq,
                "acl_name": f"VPN_B{b}",
            }
        )
        seq += 10

    return {"common": common, "sites": sites}


def build_inventory(top: Dict[str, Any]) -> Dict[str, Any]:
    branches: List[int] = sorted(set(top.get("branches", [])))
    rif = top["interfaces"]["router"]

    devices: Dict[str, Any] = {}

    # HQ
    devices["R-HQ"] = {
        "role": "router",
        "host": "10.99.0.1",
        "device_type": "cisco_ios",
        "wan_if": rif["wan_if"],
        "lan_trunk_if": rif["lan_trunk_if"],
    }
    devices["S-HQ"] = {"role": "switch", "host": "10.99.0.11", "device_type": "cisco_ios"}

    # Branches
    for b in branches:
        devices[f"R-B{b}"] = {
            "role": "router",
            "host": mgmt_router_ip(b),
            "device_type": "cisco_ios",
            "wan_if": rif["wan_if"],
            "lan_trunk_if": rif["lan_trunk_if"],
        }
        devices[f"S-B{b}"] = {"role": "switch", "host": mgmt_switch_ip(b), "device_type": "cisco_ios"}

    # Seed WAN switch (not automated)
    devices["S-WAN"] = {"role": "seed", "host": "10.99.255.10", "device_type": "cisco_ios"}

    return {"devices": devices}


def build_switch_vars(top: Dict[str, Any]) -> Dict[str, Any]:
    branches: List[int] = sorted(set(top.get("branches", [])))
    sif = top["interfaces"]["switch"]

    sw_common = {
        "mgmt_vlan": 99,
        "staff_vlan": 10,
        "pos_vlan": 20,
        "guest_vlan": 30,
        "extra_vlans": [{"id": 10, "name": "STAFF"}, {"id": 20, "name": "POS"}, {"id": 30, "name": "GUEST"}],
    }

    switches: Dict[str, Any] = {}

    def mk_access(name: str, idx: int) -> Dict[str, Any]:
        return {
            "role": "access",
            "trunk_to_router": sif["trunk_to_router"],
            "trunk_allowed_vlans": "1,1002,1003,1004,1005,99,10,20,30",
            # If you want plug-and-play test ports, uncomment and choose the port:
            # "staff_ports": "Fa4/1",
        }

    switches["S-HQ"] = mk_access("S-HQ", 0)
    switches["S-HQ"]["mgmt_access_ports"] = "Fa4/15"

    for b in branches:
        switches[f"S-B{b}"] = mk_access(f"S-B{b}", b)

    return {"common": sw_common, "switches": switches}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--topology", default="topology.yaml")
    args = ap.parse_args()

    top = yaml.safe_load((BASE_DIR / args.topology).read_text(encoding="utf-8"))

    dump_yaml(BASE_DIR / "sites.yaml", build_sites(top))
    dump_yaml(BASE_DIR / "inventory.yaml", build_inventory(top))
    dump_yaml(BASE_DIR / "switch_vars.yaml", build_switch_vars(top))

    print("Generated sites.yaml, inventory.yaml, switch_vars.yaml")


if __name__ == "__main__":
    main()

