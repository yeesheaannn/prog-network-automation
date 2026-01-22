from __future__ import annotations

import argparse
import subprocess
from pathlib import Path
from typing import Any, Dict, List

import yaml

BASE_DIR = Path(__file__).resolve().parent.parent


def main() -> None:
    ap = argparse.ArgumentParser(description="Add a branch and auto-generate derived YAMLs + seed configs")
    ap.add_argument("--id", type=int, required=True, help="Branch number, e.g. 3 for B3")
    ap.add_argument("--topology", default="topology.yaml")
    args = ap.parse_args()

    if args.id <= 0:
        raise SystemExit("Branch id must be >= 1 (B1, B2, B3...). HQ is implicit.")

    topo_path = BASE_DIR / args.topology
    if not topo_path.exists():
        raise SystemExit(f"Missing {topo_path}. Create topology.yaml first.")

    top: Dict[str, Any] = yaml.safe_load(topo_path.read_text(encoding="utf-8")) or {}
    branches: List[int] = list(top.get("branches", []))

    if args.id not in branches:
        branches.append(args.id)

    top["branches"] = sorted(set(int(x) for x in branches))
    topo_path.write_text(yaml.safe_dump(top, sort_keys=False), encoding="utf-8")
    print(f"Updated {args.topology}: branches={top['branches']}")

    # 1) Regenerate inventory.yaml / sites.yaml / switch_vars.yaml
    build_dynamic = BASE_DIR / "scripts" / "build_dynamic.py"
    print(f"Running: python3 {build_dynamic}")
    subprocess.check_call(["python3", str(build_dynamic)])

    # 2) Generate seed configs for the new branch only
    seed_gen = BASE_DIR / "scripts" / "seed_gen.py"
    print(f"Running: python3 {seed_gen} --only-branch {args.id}")
    subprocess.check_call(["python3", str(seed_gen), "--only-branch", str(args.id)])

    print("Done. Seed configs are in out/seed/ (paste into devices manually).")


if __name__ == "__main__":
    main()

