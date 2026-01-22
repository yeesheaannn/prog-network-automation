from __future__ import annotations

from common import BASE_DIR, connect_device, load_yaml


def ping(conn, dest: str, source: str) -> str:
    # IOS ping syntax varies; this works on most IOS/IOSv images
    cmd = f"ping {dest} source {source} repeat 5"
    return conn.send_command(cmd, expect_string=r"#")


def main() -> None:
    inv = load_yaml(BASE_DIR / "inventory.yaml")["devices"]
    sites_yaml = load_yaml(BASE_DIR / "sites.yaml")
    common = sites_yaml["common"]
    sites = sites_yaml["sites"]

    username = common["username"]
    password = common["password"]
    secret = common.get("enable_secret", password)

    # NAT demo target (HQ loopback)
    nat_target = sites["HQ"]["internet_loopback"]

    scenarios = [
        ("R-B1", nat_target, "10.11.10.1", "NAT demo (B1 STAFF -> Internet loopback)"),
        ("R-B2", nat_target, "10.12.10.1", "NAT demo (B2 STAFF -> Internet loopback)"),
        ("R-B1", "10.10.10.1", "10.11.10.1", "VPN demo (B1 STAFF -> HQ STAFF gw)"),
        ("R-B2", "10.10.10.1", "10.12.10.1", "VPN demo (B2 STAFF -> HQ STAFF gw)"),
    ]

    for router_name, dest, src, label in scenarios:
        meta = inv.get(router_name)
        if not meta:
            continue

        print(f"\n=== TEST: {label} | {router_name} -> {dest} (source {src}) ===")
        conn = None
        try:
            conn = connect_device(
                host=str(meta["host"]),
                device_type=str(meta.get("device_type", "cisco_ios")),
                username=username,
                password=password,
                secret=secret,
            )
            print(ping(conn, dest, src))
            print("\n-- OSPF neighbors --")
            print(conn.send_command("show ip ospf neighbor"))
            print("\n-- NAT translations --")
            print(conn.send_command("show ip nat translations"))
            print("\n-- IPsec state --")
            print(conn.send_command("show crypto isakmp sa"))
            print(conn.send_command("show crypto ipsec sa"))
        finally:
            if conn:
                conn.disconnect()


if __name__ == "__main__":
    main()
