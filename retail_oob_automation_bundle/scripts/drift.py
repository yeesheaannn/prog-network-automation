from __future__ import annotations

import argparse
import re
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from common import BASE_DIR, EVIDENCE_DIR, connect_device, device_to_site, load_yaml, save_json


# -----------------------------
# Helpers: parsing + assertions
# -----------------------------

def _upper(s: str) -> str:
    return (s or "").upper()


def extract_block(run: str, header_pat: str) -> str:
    """
    Extract an IOS config block starting at a line matching header_pat and ending
    before the next top-level stanza (non-indented, not '!').

    Example header_pat:
      r"^interface GigabitEthernet5/0$"
      r"^router ospf 10$"
      r"^router ospf 99 vrf MGMT$"
    """
    run = run or ""
    lines = run.splitlines()
    hdr_re = re.compile(header_pat, re.IGNORECASE)

    start = None
    for i, line in enumerate(lines):
        if hdr_re.match(line.strip()):
            start = i
            break
    if start is None:
        return ""

    out = [lines[start]]
    for j in range(start + 1, len(lines)):
        ln = lines[j]
        if not ln.strip():
            continue
        if ln.startswith("!"):
            continue

        # New top-level stanza begins (not indented)
        if not ln.startswith(" "):
            break
        out.append(ln)
    return "\n".join(out) + "\n"


def must_contain(title: str, text: str, needles: List[str]) -> Tuple[str, bool, str]:
    for n in needles:
        if n not in text:
            return (title, False, f"Missing expected line: {n}")
    return (title, True, "")


def must_match_regex(title: str, text: str, pattern: str, hint: str) -> Tuple[str, bool, str]:
    if re.search(pattern, text, re.IGNORECASE | re.MULTILINE):
        return (title, True, "")
    return (title, False, hint)


def parse_nat_hits(nat_stats: str) -> Optional[int]:
    # Example: Hits: 12  Misses: 3
    m = re.search(r"Hits:\s*(\d+)\s+Misses:\s*(\d+)", nat_stats or "", re.IGNORECASE)
    if not m:
        return None
    return int(m.group(1))


def parse_ipsec_pkt_counts(ipsec_sa: str) -> Tuple[int, int]:
    # IOS typically prints: pkts encaps: X, pkts decaps: Y
    enc = 0
    dec = 0
    for m in re.finditer(r"pkts encaps:\s*(\d+)", ipsec_sa or "", re.IGNORECASE):
        enc += int(m.group(1))
    for m in re.finditer(r"pkts decaps:\s*(\d+)", ipsec_sa or "", re.IGNORECASE):
        dec += int(m.group(1))
    return enc, dec


def ios_ping(conn, dest: str, source: str, repeat: int = 3) -> str:
    """
    Try one-line extended ping. If unsupported, fall back to interactive ping.
    """
    cmd = f"ping {dest} source {source} repeat {repeat}"
    out = conn.send_command_timing(cmd)
    low = (out or "").lower()

    if "% invalid input" not in low and "unknown command" not in low:
        return out

    # Fallback interactive (common IOS flow)
    out = conn.send_command_timing("ping")
    out += conn.send_command_timing(dest)      # Protocol [ip]:
    out += conn.send_command_timing("")        # Target IP address:
    out += conn.send_command_timing(str(repeat))  # Repeat count [5]:
    out += conn.send_command_timing("")        # Datagram size [100]:
    out += conn.send_command_timing("")        # Timeout in seconds [2]:
    out += conn.send_command_timing("y")       # Extended commands [n]:
    out += conn.send_command_timing(source)    # Source address or interface:
    out += conn.send_command_timing("")        # Type of service [0]:
    out += conn.send_command_timing("")        # Set DF bit in IP header? [no]:
    out += conn.send_command_timing("")        # Validate reply data? [no]:
    out += conn.send_command_timing("")        # Data pattern [0xABCD]:
    out += conn.send_command_timing("")        # Loose, Strict, Record, Timestamp, Verbose[none]:
    out += conn.send_command_timing("")        # Sweep range of sizes [n]:
    return out


def device_index(name: str, mgmt_host: str) -> int:
    """
    Determine site index:
    - HQ => 0
    - R-B<n> => n
    Fallback: parse from mgmt_host 10.99.<idx>.1
    """
    n = (name or "").upper()
    if n == "R-HQ":
        return 0
    m = re.match(r"R-B(\d+)$", n)
    if m:
        return int(m.group(1))

    # fallback from 10.99.<idx>.1
    m2 = re.match(r"10\.99\.(\d+)\.\d+", str(mgmt_host))
    if m2:
        return int(m2.group(1))

    return 0


# -----------------------------
# Router checks (Level 3)
# -----------------------------

def router_checks(
    name: str,
    run: str,
    site: Dict[str, Any],
    common: Dict[str, Any],
    inv_meta: Dict[str, Any],
    active_results: Dict[str, Any] | None = None,
) -> List[Tuple[str, str, str]]:
    """
    Return list of (STATUS, TITLE, DETAILS)
      STATUS in {PASS, FAIL, WARN}
    """
    out: List[Tuple[str, str, str]] = []

    wan_if = str(inv_meta.get("wan_if", "GigabitEthernet5/0"))
    lan_if = str(inv_meta.get("lan_trunk_if", "FastEthernet0/0"))

    services_pid = int(common.get("ospf_process", 10))
    ipsec_on = bool(common.get("ipsec_enable", False))
    nat_on = bool(common.get("nat_overload", False))

    idx = device_index(name, str(inv_meta.get("host", "")))
    expected_mgmt_lan_ip = str(inv_meta.get("host", ""))  # 10.99.idx.1 (seed)
    expected_mgmt_wan_ip = f"10.99.255.{idx + 1}"

    # ---- Seed integrity checks ----
    blk_vrf = run
    if "ip vrf MGMT" not in blk_vrf:
        out.append(("FAIL", "Seed: MGMT VRF exists", "Missing 'ip vrf MGMT'"))
    else:
        if "rd 99:99" not in blk_vrf:
            out.append(("FAIL", "Seed: MGMT VRF RD", "Missing 'rd 99:99' under MGMT VRF"))
        else:
            out.append(("PASS", "Seed: MGMT VRF intact", ""))

    blk_gi_mgmt = extract_block(run, rf"^interface {re.escape(wan_if)}\.99$")
    if not blk_gi_mgmt:
        out.append(("FAIL", f"Seed: {wan_if}.99 exists", "Missing management subinterface"))
    else:
        chk = must_contain(
            f"Seed: {wan_if}.99 VRF+IP",
            blk_gi_mgmt,
            ["ip vrf forwarding MGMT", f"ip address {expected_mgmt_wan_ip} 255.255.255.0"],
        )
        out.append(("PASS" if chk[1] else "FAIL", chk[0], chk[2]))

    blk_fa_mgmt = extract_block(run, rf"^interface {re.escape(lan_if)}\.99$")
    if not blk_fa_mgmt:
        out.append(("FAIL", f"Seed: {lan_if}.99 exists", "Missing management LAN subinterface"))
    else:
        chk = must_contain(
            f"Seed: {lan_if}.99 VRF+IP",
            blk_fa_mgmt,
            ["ip vrf forwarding MGMT", f"ip address {expected_mgmt_lan_ip} 255.255.255.0"],
        )
        out.append(("PASS" if chk[1] else "FAIL", chk[0], chk[2]))

    blk_ospf_mgmt = extract_block(run, r"^router ospf 99 vrf MGMT$")
    if not blk_ospf_mgmt:
        out.append(("FAIL", "Seed: OSPF 99 vrf MGMT exists", "Missing MGMT OSPF process"))
    else:
        out.append(("PASS", "Seed: OSPF 99 vrf MGMT exists", ""))

    # ---- Services correctness checks ----

    # WAN underlay interface must have correct IP + nat outside + crypto map (if enabled)
    blk_wan = extract_block(run, rf"^interface {re.escape(wan_if)}$")
    if not blk_wan:
        out.append(("FAIL", f"Services: {wan_if} exists", "Missing WAN underlay interface stanza"))
    else:
        exp = [f"ip address {site['wan_ip']} {site['wan_mask']}"]
        if nat_on:
            exp.append("ip nat outside")
        exp.append("ip ospf network broadcast")
        if ipsec_on:
            exp.append("crypto map CMAP")

        chk = must_contain(f"Services: {wan_if} underlay config", blk_wan, exp)
        out.append(("PASS" if chk[1] else "FAIL", chk[0], chk[2]))

    # ROAS VLAN subinterfaces must exist and be correct
    vlans = site.get("vlans", []) or []
    for v in vlans:
        vid = int(v["id"])
        gw = str(v["gw"])
        blk = extract_block(run, rf"^interface {re.escape(lan_if)}\.{vid}$")
        if not blk:
            out.append(("FAIL", f"Services: {lan_if}.{vid} exists", "Missing VLAN subinterface"))
            continue

        exp = [f"encapsulation dot1Q {vid}", f"ip address {gw} 255.255.255.0"]
        if nat_on:
            exp.append("ip nat inside")
        acl = str(v.get("acl_in") or "").strip()
        if acl:
            exp.append(f"ip access-group {acl} in")
        chk = must_contain(f"Services: VLAN {vid} subif correct", blk, exp)
        out.append(("PASS" if chk[1] else "FAIL", chk[0], chk[2]))

    # ACL definitions must exist
    for acl_name in ["GUEST_IN", "POS_IN", "NAT_INSIDE"]:
        if f"ip access-list extended {acl_name}" not in run:
            out.append(("FAIL", f"Services: ACL {acl_name} defined", f"Missing ACL {acl_name}"))
        else:
            out.append(("PASS", f"Services: ACL {acl_name} defined", ""))

    # NAT overload must reference correct WAN interface
    if nat_on:
        nat_stmt = f"ip nat inside source list NAT_INSIDE interface {wan_if} overload"
        if nat_stmt not in run:
            out.append(("FAIL", "Services: NAT overload binding", f"Expected exact: {nat_stmt}"))
        else:
            out.append(("PASS", "Services: NAT overload binding", ""))

    # OSPF services PID must exist with correct networks
    blk_ospf = extract_block(run, rf"^router ospf {services_pid}$")
    if not blk_ospf:
        out.append(("FAIL", f"Services: OSPF {services_pid} exists", "Missing services OSPF process"))
    else:
        exp = [
            f"router-id {site['router_id']}",
            f"network {site['wan_net']} {site['wan_wc']} area {common['ospf_area']}",
            f"network {site['site_summary']} {site['site_summary_wc']} area {common['ospf_area']}",
        ]
        chk = must_contain(f"Services: OSPF {services_pid} networks", blk_ospf, exp)
        out.append(("PASS" if chk[1] else "FAIL", chk[0], chk[2]))

    # IPsec correctness: crypto map objects and per-peer keys/ACLs
    if ipsec_on:
        if "crypto isakmp policy 10" not in run:
            out.append(("FAIL", "Services: ISAKMP policy 10", "Missing ISAKMP policy 10"))
        else:
            out.append(("PASS", "Services: ISAKMP policy 10", ""))

        # peers defined in sites.yaml
        peers = site.get("ipsec_peers", []) or []
        for p in peers:
            peer_ip = str(p["peer_wan_ip"])
            acl = str(p["acl_name"])
            # ISAKMP key line
            if f"crypto isakmp key {common.get('ipsec_psk','')} address {peer_ip}" not in run:
                out.append(("FAIL", f"Services: ISAKMP key for {peer_ip}", "Missing key for peer"))
            else:
                out.append(("PASS", f"Services: ISAKMP key for {peer_ip}", ""))

            # crypto ACL
            if f"ip access-list extended {acl}" not in run:
                out.append(("FAIL", f"Services: VPN ACL {acl}", "Missing VPN ACL"))
            else:
                out.append(("PASS", f"Services: VPN ACL {acl}", ""))

        # crypto map applied already checked via WAN block, but also check CMAP exists
        if "crypto map CMAP" not in run:
            out.append(("FAIL", "Services: crypto map CMAP exists", "Missing crypto map definition"))
        else:
            out.append(("PASS", "Services: crypto map CMAP exists", ""))

    # ---- Active/functional checks (Level 3) ----
    # These rely on active_results collected live (pings + show outputs after)
    if active_results is not None:
        # NAT functional: hits must increase and/or translation must appear
        if nat_on:
            before = active_results.get("nat_hits_before")
            after = active_results.get("nat_hits_after")
            nat_trans = active_results.get("show ip nat translations", "")

            if isinstance(before, int) and isinstance(after, int) and after > before:
                out.append(("PASS", "Functional: NAT hits increased after ping", f"Hits {before} -> {after}"))
            elif "icmp" in (nat_trans or "").lower() or (nat_trans or "").strip():
                out.append(("PASS", "Functional: NAT translation present", "Translation table not empty"))
            else:
                out.append((
                    "FAIL",
                    "Functional: NAT working (hits/translation)",
                    "No NAT hit increase and no translation seen. Ensure default route to R-INET and NAT target reachable."
                ))

        # IPsec functional: SAs should be up and pkt counters increase (enc/dec)
        if ipsec_on:
            isakmp = active_results.get("show crypto isakmp sa", "")
            ipsec_sa = active_results.get("show crypto ipsec sa", "")
            enc, dec = parse_ipsec_pkt_counts(ipsec_sa)

            if "QM_IDLE" in _upper(isakmp) or "MM_ACTIVE" in _upper(isakmp) or "QM" in _upper(isakmp):
                out.append(("PASS", "Functional: ISAKMP SA established", ""))
            else:
                out.append(("FAIL", "Functional: ISAKMP SA established", "No SA state seen (expect QM_IDLE)."))

            if enc > 0 or dec > 0:
                out.append(("PASS", "Functional: IPsec traffic counters >0", f"enc={enc}, dec={dec}"))
            else:
                out.append(("FAIL", "Functional: IPsec traffic counters >0", "Enc/Dec counters are zero. Generate inter-site traffic."))

    return out


# -----------------------------
# Switch checks (Level 2/3)
# -----------------------------

def switch_checks(
    name: str,
    outputs: Dict[str, str],
    sw_vars: Dict[str, Any],
) -> List[Tuple[str, str, str]]:
    out: List[Tuple[str, str, str]] = []

    sw_common = sw_vars.get("common", {})
    sw = sw_vars.get("switches", {}).get(name, {})

    # VLAN existence (services)
    vlan_brief = outputs.get("show vlan brief", "")
    for v in (sw_common.get("extra_vlans") or []):
        vid = str(v.get("id"))
        if re.search(rf"^\s*{re.escape(vid)}\s+", vlan_brief, re.MULTILINE):
            out.append(("PASS", f"Services: VLAN {vid} exists", ""))
        else:
            out.append(("FAIL", f"Services: VLAN {vid} exists", f"VLAN {vid} not found in show vlan brief"))

    # Trunk to router should be trunking and include VLANs
    trunk_out = outputs.get("show interfaces trunk", "")
    trunk_if = sw.get("trunk_to_router") or "Fa4/0"
    trunk_ok = trunk_if.lower() in trunk_out.lower() and "trunking" in trunk_out.lower()
    out.append(("PASS" if trunk_ok else "FAIL", "Services: trunk to router trunking", f"Expected {trunk_if} trunking"))

    # Allowed VLAN sanity (best-effort)
    allowed = str(sw.get("trunk_allowed_vlans") or "")
    if allowed:
        needed = ["99", "10", "20", "30"]
        miss = [x for x in needed if x not in allowed.split(",")]
        if miss:
            out.append(("WARN", "Services: trunk allowed VLANs include 99/10/20/30", f"Missing in allowed list: {miss}"))
        else:
            out.append(("PASS", "Services: trunk allowed VLANs include 99/10/20/30", ""))

    return out


# -----------------------------
# Main
# -----------------------------

def main() -> None:
    ap = argparse.ArgumentParser(description="Highest-level drift/compliance checker (existence + correctness + functional NAT/IPsec)")
    ap.add_argument("--only", default="ALL", help="Device name (e.g., R-HQ) or ALL")
    ap.add_argument("--role", choices=["router", "switch", "all"], default="all")
    ap.add_argument("--active", action="store_true", help="Run functional traffic tests (NAT + IPsec) before checks")
    ap.add_argument("--nat-target", default="", help="Fake Internet target IP (default 8.8.8.8 or sites.yaml common.nat_test_target)")
    args = ap.parse_args()

    inv = load_yaml(BASE_DIR / "inventory.yaml")["devices"]
    sites_yaml = load_yaml(BASE_DIR / "sites.yaml")
    common = sites_yaml["common"]
    sites = sites_yaml["sites"]

    try:
        sw_vars = load_yaml(BASE_DIR / "switch_vars.yaml")
    except Exception:
        sw_vars = {"common": {}, "switches": {}}

    username = common["username"]
    password = common["password"]
    secret = common.get("enable_secret", password)

    nat_target = args.nat_target.strip() or str(common.get("nat_test_target", "8.8.8.8"))

    ts = datetime.now().isoformat(timespec="seconds")
    report: Dict[str, Any] = {"timestamp": ts, "active": bool(args.active), "devices": {}}

    failures = 0

    for name, meta in inv.items():
        role = str(meta.get("role"))
        if role not in {"router", "switch"}:
            continue
        if args.role != "all" and role != args.role:
            continue
        if args.only != "ALL" and name != args.only:
            continue

        print(f"\n=== DRIFT CHECK {name} ({role}) @ {meta['host']} ===")
        conn = None

        try:
            conn = connect_device(
                host=str(meta["host"]),
                device_type=str(meta.get("device_type", "cisco_ios")),
                username=username,
                password=password,
                secret=secret,
            )

            # Always collect base show outputs
            outputs: Dict[str, str] = {}
            outputs["show running-config"] = conn.send_command("show running-config")

            if role == "router":
                # Active tests: generate NAT + IPsec traffic, then re-collect relevant counters
                active_results: Dict[str, Any] | None = None
                if args.active:
                    active_results = {}

                    # NAT hits baseline
                    nat_stats_before = conn.send_command("show ip nat statistics")
                    active_results["show ip nat statistics (before)"] = nat_stats_before
                    active_results["nat_hits_before"] = parse_nat_hits(nat_stats_before)

                    # NAT trigger: ping fake Internet from STAFF GW (VLAN 10 GW)
                    site_name = device_to_site(name)
                    site = sites.get(site_name, {})
                    src_ip = None
                    for v in (site.get("vlans") or []):
                        if int(v.get("id", 0)) == 10:
                            src_ip = str(v.get("gw"))
                            break
                    if src_ip:
                        active_results["ping_nat"] = ios_ping(conn, nat_target, src_ip, repeat=3)
                    else:
                        active_results["ping_nat"] = "SKIP: no VLAN10 gw found in sites.yaml"

                    # Re-check NAT after
                    nat_stats_after = conn.send_command("show ip nat statistics")
                    nat_trans = conn.send_command("show ip nat translations")
                    active_results["show ip nat statistics"] = nat_stats_after
                    active_results["show ip nat translations"] = nat_trans
                    active_results["nat_hits_after"] = parse_nat_hits(nat_stats_after)

                    # IPsec trigger: ping remote VLAN10 gateways (per peer)
                    # This will bring up SAs without needing end-host PCs.
                    peers = (site.get("ipsec_peers") or [])
                    vpn_pings: List[str] = []
                    for p in peers:
                        # remote_summary like 10.11.0.0 -> remote VLAN10 gw 10.11.10.1
                        remote_sum = str(p.get("remote_summary", ""))
                        m = re.match(r"(\d+)\.(\d+)\.(\d+)\.(\d+)", remote_sum)
                        if m:
                            remote_vlan10_gw = f"{m.group(1)}.{m.group(2)}.10.1"
                            if src_ip:
                                vpn_pings.append(f"== ping {remote_vlan10_gw} source {src_ip} ==")
                                vpn_pings.append(ios_ping(conn, remote_vlan10_gw, src_ip, repeat=3))
                    active_results["ping_vpn"] = "\n".join(vpn_pings) if vpn_pings else "SKIP: no ipsec peers found"

                    # Collect IPsec state after triggers
                    active_results["show crypto isakmp sa"] = conn.send_command("show crypto isakmp sa")
                    active_results["show crypto ipsec sa"] = conn.send_command("show crypto ipsec sa")

                # Run router drift checks
                run = outputs["show running-config"]
                site_name = device_to_site(name)
                site = sites.get(site_name)
                if not site:
                    print(f"FAIL: No site mapping for {name} -> {site_name} in sites.yaml")
                    failures += 1
                    continue

                checks = router_checks(name, run, site, common, meta, active_results)

                # Print + store
                dev_fail = False
                for status, title, detail in checks:
                    if status == "PASS":
                        print(f"PASS: {title}")
                    elif status == "WARN":
                        print(f"WARN: {title}")
                        if detail:
                            print(f"  -> {detail}")
                    else:
                        print(f"FAIL: {title}")
                        dev_fail = True
                        if detail:
                            print(f"  -> {detail}")

                if dev_fail:
                    failures += 1

                report["devices"][name] = {
                    "role": role,
                    "host": meta["host"],
                    "checks": [{"status": s, "title": t, "detail": d} for s, t, d in checks],
                    "active_results": active_results,
                }

            else:
                # switch checks
                outputs["show vlan brief"] = conn.send_command("show vlan brief")
                outputs["show interfaces trunk"] = conn.send_command("show interfaces trunk")
                outputs["show etherchannel summary"] = conn.send_command("show etherchannel summary")

                checks = switch_checks(name, outputs, sw_vars)

                dev_fail = False
                for status, title, detail in checks:
                    if status == "PASS":
                        print(f"PASS: {title}")
                    elif status == "WARN":
                        print(f"WARN: {title}")
                        if detail:
                            print(f"  -> {detail}")
                    else:
                        print(f"FAIL: {title}")
                        dev_fail = True
                        if detail:
                            print(f"  -> {detail}")

                if dev_fail:
                    failures += 1

                report["devices"][name] = {
                    "role": role,
                    "host": meta["host"],
                    "outputs": outputs,
                    "checks": [{"status": s, "title": t, "detail": d} for s, t, d in checks],
                }

        finally:
            if conn:
                conn.disconnect()

    # Save evidence
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    out_file = EVIDENCE_DIR / "drift_report.json"
    save_json(out_file, report)
    print(f"\nSaved drift report to: {out_file}")

    if failures:
        raise SystemExit(2)


if __name__ == "__main__":
    main()

