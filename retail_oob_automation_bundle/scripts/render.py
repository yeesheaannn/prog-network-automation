from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from jinja2 import Environment, FileSystemLoader

from common import BASE_DIR, BASELINE_DIR, CONFIG_DIR, device_to_site, load_yaml


def main() -> None:
    inventory = load_yaml(BASE_DIR / "inventory.yaml")["devices"]
    sites_yaml = load_yaml(BASE_DIR / "sites.yaml")
    common = sites_yaml["common"]
    sites = sites_yaml["sites"]
    sw_vars = load_yaml(BASE_DIR / "switch_vars.yaml")

    env = Environment(loader=FileSystemLoader(str(BASE_DIR / "templates")), autoescape=False)
    router_tpl = env.get_template("router_full.j2")
    switch_tpl = env.get_template("switch_full.j2")

    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    BASELINE_DIR.mkdir(parents=True, exist_ok=True)

    for dev_name, meta in inventory.items():
        role = meta.get("role")
        if role == "router":
            site_name = device_to_site(dev_name)
            if site_name not in sites:
                print(f"Skipping {dev_name}: site mapping           {site_name} not found in sites.yaml")
                continue
            s = sites[site_name]

            ctx: Dict[str, Any] = {
                "common": common,
                "site": s,
                "dev": {"name": dev_name, **meta},
            }
            cfg = router_tpl.render(**ctx)
        elif role == "switch":
            sname = device_to_site(dev_name)
            ctx = {
                "common": common,
                "dev": {"name": dev_name, **meta},
                "sw_common": sw_vars["common"],
                "hq": sw_vars.get("hq", {}),
                "sw": sw_vars["switches"][dev_name],
                "site_name": sname,
            }
            cfg = switch_tpl.render(**ctx)
        else:
            # Leave mgmt switch unchanged; it is OOB-only.
            continue

        out_path = CONFIG_DIR / f"{dev_name}.cfg"
        out_path.write_text(cfg, encoding="utf-8")

        baseline_path = BASELINE_DIR / f"{dev_name}.cfg"
        baseline_path.write_text(cfg, encoding="utf-8")

        print(f"Rendered {dev_name} -> {out_path}")


if __name__ == "__main__":
    main()
