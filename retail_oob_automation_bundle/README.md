# Retail Network Automation (OOB-only management)

## What you preconfigure manually (ONLY ONCE)
Paste the **seed configs** in `seed_oob/` on every device:
- Set OOB management IP (10.255.0.0/24)
- Enable SSH + local user

After that, your Ubuntu automation PC (10.255.0.100/24 on S-MGMT) can SSH to every device.

## What the automation configures (ALL via SSH over OOB)
- WAN interface IPs on routers (`g5/0`)
- OSPFv2 multiaccess on the WAN segment (DR/BDR)
- Router-on-a-stick on LAN links (VLAN 10/20/30/99)
- Switch VLANs + trunks + access ports
- HQ inter-switch EtherChannel (LACP) on `fa4/1-2` -> `port-channel1` trunk
- ACLs (Guest isolation, VTY restriction)
- NAT overload (to a simulated Internet loopback at HQ)
- IPsec site-to-site (HQ <-> Branches) using WAN IPs as peers
- Evidence pack (`audit.py`) + drift detection/auto-remediation (`drift.py`) + test harness (`test_harness.py`)

## Your interface/cabling map (as implemented in this bundle)
### Routers
- OOB: `f1/1` (to S-MGMT)
- WAN (OSPF multiaccess): `g5/0` (to S-WAN)
- LAN trunk to site switch:
  - R-HQ: `f0/0` -> S-HQ1 `f4/0`
  - R-B1: `f0/0` -> S-B1 `f4/0`
  - R-B2: `f0/0` -> S-B2 `f4/0`

**Note:** Your extra physical links (R-HQ<->R-B1 on g2/0, R-HQ<->R-B2 on g3/0, and R-HQ f0/1 -> S-HQ2 f4/0) are intentionally left **unused** by the automation to avoid routing/L2 ambiguity. You can keep them cabled; they just won't be configured.

### Switches
- OOB: `f4/15` (to S-MGMT) — automation does NOT touch this port.
- Trunk to router: `f4/0` (dot1q trunk VLAN 10/20/30/99)
- HQ inter-switch EtherChannel:
  - Members: `f4/1` and `f4/2`
  - Po: `port-channel1` (trunk VLAN 10/20/30/99)

## Addressing
### OOB management (manual seed)
- Subnet: 10.255.0.0/24
- PC: 10.255.0.100
- R-HQ: 10.255.0.11
- R-B1: 10.255.0.12
- R-B2: 10.255.0.13
- S-MGMT: 10.255.0.2
- S-HQ1: 10.255.0.21
- S-HQ2: 10.255.0.22
- S-B1: 10.255.0.23
- S-B2: 10.255.0.24

### WAN (script)
- Subnet: 172.16.0.0/24 (on g5/0)
- R-HQ: 172.16.0.1
- R-B1: 172.16.0.2
- R-B2: 172.16.0.3

### Site LANs (script)
- HQ: 10.10.0.0/16
- B1: 10.11.0.0/16
- B2: 10.12.0.0/16

VLANs per site:
- VLAN10 STAFF: 10.<site>.10.0/24 gw .1
- VLAN20 POS:   10.<site>.20.0/24 gw .1
- VLAN30 GUEST: 10.<site>.30.0/24 gw .1
- VLAN99 MGMT:  10.<site>.99.0/24 gw .1 (in-band mgmt for hosts; NOT used for OOB automation)

### "Internet" simulation for NAT demo (script)
- R-HQ advertises loopback: 198.51.100.1/32 in OSPF
- Branch LAN hosts ping 198.51.100.1 to generate NAT translations (not encrypted)

## Quickstart
1) Paste seed configs in `seed_oob/` onto each device (console).
2) On Ubuntu PC connected to S-MGMT:
   - IP 10.255.0.100/24
   - Ensure SSH works to all devices: `ssh admin@10.255.0.11` etc.
3) Install deps:
   ```bash
   pip install -r requirements.txt
   ```
4) Render full configs:
   ```bash
   python3 scripts/render.py
   ```
5) Push configs (routers first, then switches):
   ```bash
   python3 scripts/push.py --role router
   python3 scripts/push.py --role switch
   ```
6) Evidence pack:
   ```bash
   python3 scripts/audit.py
   ```
7) WOW factor:
   - Break something manually (e.g., remove VLAN from a trunk or shut one Po member)
   - Run drift check/remediate:
     ```bash
     python3 scripts/drift.py --check
     python3 scripts/drift.py --remediate
     ```
   - Run test harness:
     ```bash
     python3 scripts/test_harness.py
     ```

## SSH legacy compatibility
If Ubuntu OpenSSH complains about key exchange/cipher, add this to `~/.ssh/config`:

```
Host 10.255.0.*
    KexAlgorithms +diffie-hellman-group14-sha1
    Ciphers +aes128-cbc,aes256-cbc,aes192-cbc,3des-cbc
    HostKeyAlgorithms +ssh-rsa
    PubkeyAcceptedAlgorithms +ssh-rsa
```

Netmiko/Paramiko usually works without these changes, but manual SSH may need it.
