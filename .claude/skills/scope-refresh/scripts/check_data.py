#!/usr/bin/env python3
"""Offline consistency checks on the scope data. Needs no network.

Run before and after a refresh; the difference is the refresh's effect.

    python3 .claude/skills/scope-refresh/scripts/check_data.py [--json]
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(subprocess.check_output(
    ["git", "-C", str(Path(__file__).parent), "rev-parse", "--show-toplevel"], text=True).strip())
HOST = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


def lines(p: Path) -> list[str]:
    if not p.exists():
        return []
    return [l.strip().lower() for l in p.read_text(errors="replace").splitlines()
            if l.strip() and not l.lstrip().startswith("#")]


def root_of(host: str, roots: set[str]) -> str | None:
    parts = host.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        if cand in roots:
            return cand
    return None


def main() -> None:
    valid = lines(ROOT / "scope/rijksoverheid.txt")
    invalid = lines(ROOT / "scope/rijksoverheid_invalid.txt")
    vs = set(valid)
    storage = ROOT / "storage/rijksoverheid"
    dirs = {d for d in os.listdir(storage) if (storage / d).is_dir()} if storage.exists() else set()
    subs = lines(ROOT / "storage/subdomains.txt")

    nets, bad_ip = [], []
    for l in lines(ROOT / "ip.txt"):
        try:
            nets.append(ipaddress.ip_network(l.split()[0], strict=True))
        except ValueError as e:
            bad_ip.append(f"{l} ({e})")
    covered = sorted({str(b) for a in nets for b in nets
                      if a != b and a.version == b.version and b.subnet_of(a)})

    r = {
        "valid_domains": len(vs),
        "invalid_domains": len(set(invalid)),
        "duplicates_valid": len(valid) - len(vs),
        "duplicates_invalid": len(invalid) - len(set(invalid)),
        "in_both_lists": sorted(vs & set(invalid)),
        "malformed_valid": [d for d in valid if not HOST.match(d)],
        "non_nl_valid": [d for d in valid if not d.endswith(".nl")],
        "subdomains": len(set(subs)),
        "subdomains_outside_scope": len([s for s in set(subs) if not root_of(s, vs)]),
        "storage_dirs_outside_scope": sorted(dirs - vs),
        "valid_without_subdomain_data": len(vs - dirs),
        "ip_ranges": len(nets),
        "ip_bad_lines": bad_ip,
        "ip_ranges_inside_another": covered,
        "verification_ledger": (ROOT / "scope/verification_log.jsonl").exists(),
    }

    if "--json" in sys.argv:
        print(json.dumps(r, indent=2))
        return
    for k, v in r.items():
        if isinstance(v, list):
            shown = ", ".join(v[:8]) + (f" ... (+{len(v) - 8})" if len(v) > 8 else "")
            print(f"{k:32} {len(v):>6}  {shown}")
        else:
            print(f"{k:32} {v!s:>6}")


if __name__ == "__main__":
    main()
