from __future__ import annotations

from datetime import datetime

from common import BASE_DIR, EVIDENCE_DIR, connect_device, device_to_site, load_yaml, save_json

SHOWS = {
    "router": [
        "show ip interface brief",
        "show ip route",
        "show ip ospf neighbor",
        "show access-lists",
        "show ip nat translations",
        "show crypto isakmp sa",
        "show crypto ipsec sa",
    ],
    "switch": [
        "show vlan brief",
        "show interfaces trunk",
        "show etherchannel summary",
        "show ip interface brief",
    ],
}


def main() -> None:
    inv = load_yaml(BASE_DIR / "inventory.yaml")["devices"]
    sites_yaml = load_yaml(BASE_DIR / "sites.yaml")
    common = sites_yaml["common"]

    username = common["username"]
    password = common["password"]
    secret = common.get("enable_secret", password)

    ts = datetime.now().isoformat(timespec="seconds")
    results = {"timestamp": ts, "devices": {}}

    for name, meta in inv.items():
        role = meta.get("role")
        if role not in {"router", "switch"}:
            continue

        print(f"\n=== AUDIT {name} ({role}) @ {meta['host']} ===")
        conn = None
        try:
            conn = connect_device(
                host=str(meta["host"]),
                device_type=str(meta.get("device_type", "cisco_ios")),
                username=username,
                password=password,
                secret=secret,
            )

            dev_out = {}
            for cmd in SHOWS[role]:
                try:
                    dev_out[cmd] = conn.send_command(cmd)
                except Exception as e:
                    dev_out[cmd] = f"ERROR: {e}"

            results["devices"][name] = {
                "role": role,
                "host": meta["host"],
                "outputs": dev_out,
            }

            # Quick human friendly highlights
            if role == "router":
                print(dev_out.get("show ip ospf neighbor", ""))
            if role == "switch":
                print(dev_out.get("show etherchannel summary", ""))

        finally:
            if conn:
                conn.disconnect()

    out_file = EVIDENCE_DIR / "audit_results.json"
    save_json(out_file, results)
    print(f"\nSaved evidence to {out_file}")


if __name__ == "__main__":
    main()
