#!/usr/bin/env python3
"""Technology report for every scope host that answered the fingerprint run.

Groups every Wappalyzer-detected technology by category, shows version spread,
and splits hosts by who owns the IP space they run on (reports/ip/hosts_ips.csv).

    python3 reports/subdomains/technology.py [--wa-dir DIR]

Writes reports/subdomains/technology.md and technology.csv (one row per technology).
"""
import argparse
import collections
import csv
import json
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "reports" / "subdomains"
WA = "https://raw.githubusercontent.com/enthec/webappanalyzer/main/src/"


def load_wappalyzer(d: Path):
    d.mkdir(parents=True, exist_ok=True)
    names = ["categories.json"] + [f"technologies/{c}.json" for c in "_abcdefghijklmnopqrstuvwxyz"]
    tech = {}
    for n in names:
        p = d / n.replace("technologies/", "")
        if not p.exists():
            urllib.request.urlretrieve(WA + n, p)
        if n != "categories.json":
            tech.update(json.load(open(p)))
    cats = {int(k): v["name"] for k, v in json.load(open(d / "categories.json")).items()}
    return tech, cats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--wa-dir", default="/tmp/webappanalyzer")
    args = ap.parse_args()
    tech_db, cats = load_wappalyzer(Path(args.wa_dir))

    hosts = collections.defaultdict(set)        # host -> {tech}
    answered = set()
    host_versions = collections.defaultdict(set)   # (tech) -> {(host, version)}
    for l in open(ROOT / "reports/fingerprint/httpx_compact.jsonl"):
        r = json.loads(l)
        h = (r.get("h") or "").lower()
        answered.add(h)
        for t in r.get("tech") or []:
            name, _, ver = t.partition(":")
            hosts[h].add(name)
            if ver and ver != "-":
                host_versions[name].add((h, ver))
    # count each host once per version, even if it answered on several ports
    versions = collections.defaultdict(collections.Counter)
    for name, pairs in host_versions.items():
        for _, ver in pairs:
            versions[name][ver] += 1

    owner_class = {}
    ip_csv = ROOT / "reports/ip/hosts_ips.csv"
    if ip_csv.exists():
        rank = {"central-government": 0, "other-public-sector": 1, "cloud/cdn": 2, "provider": 3}
        for r in csv.DictReader(open(ip_csv)):
            c = r["class"]
            if r["host"] not in owner_class or rank[c] < rank[owner_class[r["host"]]]:
                owner_class[r["host"]] = c

    per_tech = collections.Counter()
    per_tech_class = collections.defaultdict(collections.Counter)
    for h, ts in hosts.items():
        for t in ts:
            per_tech[t] += 1
            per_tech_class[t][owner_class.get(h, "unresolved")] += 1

    by_cat = collections.defaultdict(list)
    rows = []
    for t, n in per_tech.most_common():
        info = tech_db.get(t, {})
        cnames = [cats.get(c, "?") for c in info.get("cats", [])] or ["Uncategorised"]
        top_v = ", ".join(f"{v} ({k})" for v, k in versions[t].most_common(4))
        rows.append({"technology": t, "hosts": n, "categories": "; ".join(cnames),
                     "open_source": info.get("oss", ""), "top_versions": top_v,
                     "central_gov_ip": per_tech_class[t]["central-government"],
                     "other_public_ip": per_tech_class[t]["other-public-sector"],
                     "cloud_ip": per_tech_class[t]["cloud/cdn"],
                     "provider_ip": per_tech_class[t]["provider"],
                     "website": info.get("website", "")})
        by_cat[cnames[0]].append((t, n, top_v))

    with open(OUT / "technology.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    hc = collections.Counter(owner_class.get(h, "unresolved") for h in hosts)
    L = ["# Technology on Rijksoverheid hosts", "",
         f"{len(answered)} hosts answered on 80/443/8080/8443; {len(hosts)} of them had at "
         f"least one of {len(per_tech)} distinct technologies detected (Wappalyzer "
         "fingerprints of the landing page). Full table: `technology.csv`.", "",
         "## Hosts by owner of the IP space", "",
         "| IP owner (reports/ip) | Answering hosts |", "|---|--:|"]
    for c in ("central-government", "other-public-sector", "cloud/cdn", "provider", "unresolved"):
        L.append(f"| {c} | {hc[c]} |")
    L += ["", "## Top 40 technologies", "",
          "| Technology | Hosts | Category | Gov IP | Cloud IP | Provider IP | Top versions |",
          "|---|--:|---|--:|--:|--:|---|"]
    for r in rows[:40]:
        L.append(f"| {r['technology']} | {r['hosts']} | {r['categories'].split(';')[0]} | "
                 f"{r['central_gov_ip'] + r['other_public_ip']} | {r['cloud_ip']} | "
                 f"{r['provider_ip']} | {r['top_versions']} |")
    order = sorted(by_cat, key=lambda c: -sum(n for _, n, _ in by_cat[c]))
    L += ["", "## By category", ""]
    for c in order:
        items = by_cat[c][:12]
        L.append(f"**{c}** — " + ", ".join(f"{t} ({n})" for t, n, _ in items) +
                 (f", +{len(by_cat[c]) - 12} more" if len(by_cat[c]) > 12 else ""))
        L.append("")
    (OUT / "technology.md").write_text("\n".join(L))
    print(f"{len(answered)} answered, {len(hosts)} with tech, {len(per_tech)} technologies -> {OUT / 'technology.md'}")


if __name__ == "__main__":
    main()
