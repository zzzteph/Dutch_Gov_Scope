"""
Resolve every scope host and map the Dutch government's IP space.

Two complementary views:

  A. WHERE DO THE HOSTS LIVE?   resolve every root domain + subdomain (A and AAAA),
     then for each address find
       - the most specific RIPE inetnum/inet6num that holds it (netname, descr, org),
       - the announcing BGP prefix and origin AS on bgp.he.net.
     Each address is classified: central government, other public sector,
     cloud/CDN, or commercial provider.

  B. WHAT DOES THE GOVERNMENT OWN?   every RIPE inetnum / inet6num / aut-num whose
     netname, descr or organisation names a Dutch government body, whether or not
     a scope host points into it; plus the prefixes bgp.he.net shows each of those
     government ASNs announcing.

Ownership comes only from registry data that NAMES the body (RIPE object or BGP
prefix description). Hosting a government site does not make a provider's range
government owned. Nothing here edits ip.txt: review reports/ip/ first.

Inputs : scope/rijksoverheid.txt, storage/rijksoverheid/subdomains.txt
         RIPE split dumps (downloaded with --download, or --ripe-dir)
Outputs: reports/ip/hosts_ips.csv      host -> ip -> registry + BGP + class
         reports/ip/gov_ranges.csv     government-registered RIPE ranges
         reports/ip/gov_asns.csv       government ASNs and announced prefixes
         reports/ip/gov_ranges.txt     CIDR list (central government)
         reports/ip/summary.md

Usage:
    python engine/gov_ip_ranges.py --download            # full run (CI)
    python engine/gov_ip_ranges.py --ripe-dir /tmp/ripe  # dumps already present
    python engine/gov_ip_ranges.py --no-he               # skip bgp.he.net
"""

import argparse
import bisect
import collections
import csv
import gzip
import html
import ipaddress
import json
import re
import socket
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
OUT = ROOT / "reports" / "ip"
HOSTS_CHECKED = 0   # set by main(); in --reclassify mode only resolving hosts are known
RIPE_BASE = "https://ftp.ripe.net/ripe/dbase/split/"
DUMPS = ["ripe.db.organisation.gz", "ripe.db.inetnum.gz", "ripe.db.inet6num.gz",
         "ripe.db.aut-num.gz"]

# ---------------------------------------------------------------------------
# Classification patterns. Central government = ministries, their agencies and
# the High Councils of State (the same bar as resolve_asn.GOV_PATTERNS, plus
# registry-style netnames such as NL-MINBZK).
# ---------------------------------------------------------------------------
CENTRAL = [
    r"\bministerie\b", r"\brijksoverheid\b",
    # English names only for Dutch ministries ("Ministry of Automattic" is a company).
    r"\b(netherlands|dutch) ministry\b",
    r"\bministry of (defen[cs]e|foreign affairs|justice and security|finance|economic affairs|"
    r"infrastructure and water|the interior|education, culture|health, welfare|"
    r"social affairs and employment|agriculture, nature|general affairs)\b", r"\bstaat der nederlanden\b",
    r"\brijkswaterstaat\b", r"\bbelastingdienst\b", r"\brijksdienst\b", r"\bpolitie\b",
    r"\bkoninklijke marechaussee\b", r"\bdefensie\b", r"\bopenbaar ministerie\b",
    r"\bhoge raad\b", r"\btweede kamer\b", r"\beerste kamer\b", r"\braad van state\b",
    r"\balgemene rekenkamer\b", r"\bdienst justiti[eë]le inrichtingen\b",
    r"\bjustiti[eë]le informatiedienst\b", r"\bkadaster\b", r"\blogius\b",
    r"\bdienst uitvoering onderwijs\b", r"\bssc-ict\b", r"\bdienst wegverkeer\b",
    r"\bdictu\b", r"\brijkscloud\b", r"\bodc[- ]noord\b", r"\brijksinstituut\b",
    r"\bcentraal bureau voor de statistiek\b", r"\bkoninklijk nederlands meteorologisch\b",
    r"\bimmigratie- en naturalisatiedienst\b", r"\bnederlandse voedsel- en warenautoriteit\b",
    r"\bnationaal cyber security centrum\b", r"\brijksinspectie\b", r"\bnationaal archief\b",
    r"\bcentraal justitieel incassobureau\b", r"\bnederlands forensisch instituut\b",
    r"\bmin(bzk|buza|fin|def|ezk|ez|ienw|venw|ocw|szw|vws|jenv|venj|lnv|az|bz)\b",
]
OTHER_PUBLIC = [
    r"\bgemeente\b", r"\bprovincie\b", r"\bwaterschap\b", r"\bhoogheemraadschap\b",
    r"\buwv\b", r"\buitvoeringsinstituut werknemersverzekeringen\b",
    r"\bsociale verzekeringsbank\b", r"\bkamer van koophandel\b", r"\brechtspraak\b",
    r"\braad voor de rechtspraak\b", r"\bcentraal orgaan opvang asielzoekers\b",
    r"\bnederlandse zorgautoriteit\b", r"\bautoriteit\b", r"\bkoninklijke bibliotheek\b",
    r"\bknaw\b", r"\bkoninklijke nederlandse akademie\b", r"\btno\b",
    r"\bnederlandse organisatie voor toegepast\b",
]
CLOUD = [
    (r"microsoft|msft|azure", "Microsoft"), (r"amazon|aws\b", "Amazon"),
    (r"google", "Google"), (r"cloudflare", "Cloudflare"), (r"akamai", "Akamai"),
    (r"fastly", "Fastly"), (r"oracle", "Oracle"), (r"github", "GitHub"),
    (r"digitalocean", "DigitalOcean"), (r"ovh", "OVH"), (r"hetzner", "Hetzner"),
    (r"incapsula|imperva", "Imperva"), (r"leaseweb", "Leaseweb"),
]
CENTRAL_RE = re.compile("|".join(CENTRAL), re.I)
OTHER_RE = re.compile("|".join(OTHER_PUBLIC), re.I)
CLOUD_RE = [(re.compile(p, re.I), n) for p, n in CLOUD]

# RIPE placeholder objects for space it does not manage: not an owner.
PLACEHOLDER_NETNAMES = {"IANA-BLK", "NON-RIPE-NCC-MANAGED-ADDRESS-BLOCK", "IANA-NETBLOCK-8",
                        "ROOT", "EU-ZZ-2001-0600"}

# Registry text that is a placeholder, not an owner.
JUNK_DESCR = re.compile(r"^(dummy|filtered|this network range is not allocated|"
                        r"ipv6 address block not managed|ipv4 address block not managed)", re.I)


def classify(*texts: str) -> tuple[str, str]:
    blob = " | ".join(t for t in texts if t)
    m = CENTRAL_RE.search(blob)
    if m:
        return "central-government", m.group(0)
    m = OTHER_RE.search(blob)
    if m:
        return "other-public-sector", m.group(0)
    for rx, name in CLOUD_RE:
        if rx.search(blob):
            return "cloud/cdn", name
    return "provider", ""


# ---------------------------------------------------------------------------
# Hosts and DNS
# ---------------------------------------------------------------------------

def read_lines(p: Path) -> list[str]:
    if not p.exists():
        return []
    return [l.strip().lower() for l in p.read_text(errors="replace").splitlines() if l.strip()]


def resolve(host: str) -> tuple[str, list[str]]:
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError, OSError):
        return host, []
    return host, sorted({i[4][0] for i in infos})


def resolve_all(hosts, concurrency):
    out = {}
    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        for n, (h, ips) in enumerate(pool.map(resolve, hosts), 1):
            out[h] = ips
            if n % 2000 == 0:
                print(f"  {n}/{len(hosts)} resolved", flush=True)
    return out


# ---------------------------------------------------------------------------
# RIPE dumps
# ---------------------------------------------------------------------------

def download(ripe_dir: Path):
    ripe_dir.mkdir(parents=True, exist_ok=True)
    for name in DUMPS:
        dest = ripe_dir / name
        if dest.exists() and dest.stat().st_size > 0:
            continue
        print(f"  downloading {name} ...", flush=True)
        urllib.request.urlretrieve(RIPE_BASE + name, dest)


def objects(path: Path):
    """Yield RPSL objects from a gzipped split dump as {attr: [values]}."""
    obj, last = {}, None
    with gzip.open(path, "rt", encoding="latin-1", errors="replace") as f:
        for line in f:
            if line.startswith(("#", "%")):
                continue
            if not line.strip():
                if obj:
                    yield obj
                obj, last = {}, None
                continue
            if line[0] in " \t+" and last:
                obj[last][-1] += " " + line.strip(" \t+\n")
                continue
            key, _, val = line.partition(":")
            last = key.strip().lower()
            obj.setdefault(last, []).append(val.strip())
    if obj:
        yield obj


def first(o, k):
    v = o.get(k)
    return v[0] if v else ""


def parse_range(o):
    """inetnum 'a - b' or inet6num 'prefix' -> (version, start_int, end_int, text)."""
    if "inetnum" in o:
        a, _, b = first(o, "inetnum").partition("-")
        try:
            s, e = int(ipaddress.IPv4Address(a.strip())), int(ipaddress.IPv4Address(b.strip()))
        except ValueError:
            return None
        return 4, s, e, f"{a.strip()} - {b.strip()}"
    try:
        n = ipaddress.IPv6Network(first(o, "inet6num"), strict=False)
    except ValueError:
        return None
    return 6, int(n.network_address), int(n.broadcast_address), str(n)


def range_cidrs(version, s, e):
    cls = ipaddress.IPv4Address if version == 4 else ipaddress.IPv6Address
    return [str(n) for n in ipaddress.summarize_address_range(cls(s), cls(e))]


def scan_ripe(ripe_dir: Path, ips: list[str]):
    """Return (best inetnum per IP, government ranges, government aut-nums)."""
    print("  organisations ...", flush=True)
    # org id -> (name, country). Patterns such as "ministerie", "gemeente" or
    # "politie" are also Belgian, and "ministry of" is any country's, so a
    # registry object only counts when it is registered in NL.
    orgs = {first(o, "organisation"): (first(o, "org-name"), first(o, "country").upper())
            for o in objects(ripe_dir / "ripe.db.organisation.gz")}

    sorted_ips = {4: [], 6: []}
    for ip in ips:
        a = ipaddress.ip_address(ip)
        sorted_ips[a.version].append((int(a), ip))
    for v in sorted_ips:
        sorted_ips[v].sort()
    keys = {v: [k for k, _ in sorted_ips[v]] for v in sorted_ips}

    best = {}            # ip -> (size, record)
    gov_ranges = []
    for dump in ("ripe.db.inetnum.gz", "ripe.db.inet6num.gz"):
        print(f"  {dump} ...", flush=True)
        for o in objects(ripe_dir / dump):
            r = parse_range(o)
            if not r:
                continue
            v, s, e, text = r
            if first(o, "netname").upper() in PLACEHOLDER_NETNAMES or (v == 6 and s == 0):
                continue
            descr = " / ".join(d for d in o.get("descr", []) if not JUNK_DESCR.match(d))[:200]
            org_name, org_cc = orgs.get(first(o, "org"), ("", ""))
            rec = {"range": text, "netname": first(o, "netname"), "descr": descr,
                   "org": org_name, "country": first(o, "country").upper(),
                   "org_cc": org_cc, "status": first(o, "status")}
            cls, why = classify(rec["netname"], rec["descr"], rec["org"])
            dutch = rec["country"] == "NL" or org_cc == "NL"
            if dutch and cls in ("central-government", "other-public-sector"):
                gov_ranges.append({**rec, "class": cls, "match": why,
                                   "cidrs": " ".join(range_cidrs(v, s, e)), "size": e - s + 1,
                                   "version": v})
            lo = bisect.bisect_left(keys[v], s)
            hi = bisect.bisect_right(keys[v], e)
            for _, ip in sorted_ips[v][lo:hi]:
                size = e - s
                if ip not in best or size < best[ip][0]:
                    best[ip] = (size, rec)

    print("  aut-num ...", flush=True)
    gov_asns = []
    for o in objects(ripe_dir / "ripe.db.aut-num.gz"):
        org_name, org_cc = orgs.get(first(o, "org"), ("", ""))
        rec = {"asn": first(o, "aut-num"), "as_name": first(o, "as-name"),
               "descr": " / ".join(o.get("descr", []))[:200], "org": org_name}
        cls, why = classify(rec["as_name"], rec["descr"], rec["org"])
        dutch = org_cc == "NL" or rec["as_name"].upper().startswith("NL-")
        if dutch and cls in ("central-government", "other-public-sector"):
            gov_asns.append({**rec, "class": cls, "match": why})
    return {ip: r for ip, (_, r) in best.items()}, gov_ranges, gov_asns


# ---------------------------------------------------------------------------
# bgp.he.net
# ---------------------------------------------------------------------------

NET_RE = re.compile(r'href="/net/([0-9a-fA-F:.]+/\d+)"')


def he_as_prefixes(session, asn: str, timeout: int) -> list[str]:
    url = f"https://bgp.he.net/{asn.upper()}"
    for attempt in range(3):
        try:
            r = session.get(url, timeout=timeout)
            if r.status_code == 429:
                raise RuntimeError("429")
            r.raise_for_status()
            return sorted(set(html.unescape(p) for p in NET_RE.findall(r.text)))
        except Exception:
            time.sleep(3 * (attempt + 1))
    return []


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--ripe-dir", default="/tmp/ripe")
    ap.add_argument("--download", action="store_true", help="fetch the RIPE split dumps")
    ap.add_argument("--no-he", action="store_true", help="skip bgp.he.net lookups")
    ap.add_argument("--concurrency", type=int, default=100, help="DNS threads")
    ap.add_argument("--he-concurrency", type=int, default=8)
    ap.add_argument("--he-delay", type=float, default=1.0)
    ap.add_argument("--timeout", type=int, default=20)
    ap.add_argument("--reclassify", action="store_true",
                    help="re-apply the patterns to reports/ip/ from a previous run, offline")
    args = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if args.reclassify:
        rows, gov_ranges, gov_asns, as_prefixes = reclassify()
        hosts = sorted({r["host"] for r in rows})
        ip_hosts = collections.defaultdict(set)
        for r in rows:
            ip_hosts[r["ip"]].add(r["host"])
        write_outputs(rows, gov_ranges, gov_asns, as_prefixes, hosts, None, ip_hosts)
        return
    ripe_dir = Path(args.ripe_dir)

    hosts = sorted(set(read_lines(ROOT / "scope/rijksoverheid.txt"))
                   | set(read_lines(ROOT / "storage/rijksoverheid/subdomains.txt")))
    global HOSTS_CHECKED
    HOSTS_CHECKED = len(hosts)
    print(f"[1/4] Resolving {len(hosts)} hosts (A + AAAA) ...", flush=True)
    resolved = resolve_all(hosts, args.concurrency)
    ip_hosts = collections.defaultdict(set)
    for h, ips in resolved.items():
        for ip in ips:
            ip_hosts[ip].add(h)
    n_res = sum(1 for v in resolved.values() if v)
    print(f"  {n_res} hosts resolve, {len(ip_hosts)} unique addresses", flush=True)

    print("[2/4] RIPE database ...", flush=True)
    if args.download:
        download(ripe_dir)
    inet, gov_ranges, gov_asns = scan_ripe(ripe_dir, list(ip_hosts))

    print("[3/4] bgp.he.net ...", flush=True)
    bgp = {}
    as_prefixes = {}
    if not args.no_he:
        import requests
        from resolve_asn import lookup_prefixes, USER_AGENT
        known, errors = lookup_prefixes(list(ip_hosts), args.he_concurrency, args.timeout,
                                        args.he_delay)
        nets = []
        for p, rec in known.items():
            try:
                nets.append((ipaddress.ip_network(p, strict=False), rec))
            except ValueError:
                pass
        nets.sort(key=lambda x: -x[0].prefixlen)       # most specific first
        for ip in ip_hosts:
            a = ipaddress.ip_address(ip)
            for n, rec in nets:
                if n.version == a.version and a in n:
                    bgp[ip] = rec
                    break
        print(f"  {len(bgp)}/{len(ip_hosts)} addresses mapped, {len(errors)} errors", flush=True)
        s = requests.Session()
        s.headers["User-Agent"] = USER_AGENT
        for a in gov_asns:
            as_prefixes[a["asn"]] = he_as_prefixes(s, a["asn"], args.timeout)
            time.sleep(args.he_delay)

    print("[4/4] Writing reports ...", flush=True)
    rows = []
    for ip in sorted(ip_hosts, key=lambda x: (ipaddress.ip_address(x).version,
                                               int(ipaddress.ip_address(x)))):
        r = inet.get(ip, {})
        b = bgp.get(ip, {})
        dutch = r.get("country") == "NL" or r.get("org_cc") == "NL"
        if dutch:
            cls, why = classify(r.get("netname", ""), r.get("descr", ""), r.get("org", ""),
                                b.get("description", ""))
        else:   # foreign registration: only a cloud/provider label, never "government"
            cls, why = classify(b.get("description", ""))
            if cls in ("central-government", "other-public-sector"):
                cls, why = classify(r.get("org", ""), r.get("netname", ""))
                cls = cls if cls in ("cloud/cdn",) else "provider"
        for h in sorted(ip_hosts[ip]):
            rows.append({"host": h, "ip": ip, "class": cls, "match": why,
                         "ripe_range": r.get("range", ""), "netname": r.get("netname", ""),
                         "country": r.get("country") or r.get("org_cc", ""),
                         "org": r.get("org", ""), "descr": r.get("descr", ""),
                         "bgp_prefix": b.get("prefix", ""), "asn": b.get("asn", ""),
                         "as_descr": b.get("description", "")})
    write_outputs(rows, gov_ranges, gov_asns, as_prefixes, hosts, resolved, ip_hosts)
    print(f"Done: {OUT}")


def write_outputs(rows, gov_ranges, gov_asns, as_prefixes, hosts, resolved, ip_hosts):
    with open(OUT / "hosts_ips.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]) if rows else ["host"], extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)

    used = {}
    for row in rows:
        used.setdefault(row["ripe_range"], set()).add(row["host"])
    gov_ranges.sort(key=lambda g: (g["class"], g["version"], g["range"]))
    with open(OUT / "gov_ranges.csv", "w", newline="") as f:
        fields = ["class", "match", "org", "netname", "descr", "range", "cidrs", "size",
                  "country", "status", "scope_hosts"]
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for g in gov_ranges:
            w.writerow({**g, "scope_hosts": len(used.get(g["range"], ()))})
    with open(OUT / "gov_asns.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["class", "match", "asn", "as_name", "org", "descr",
                                          "he_prefixes"], extrasaction="ignore")
        w.writeheader()
        for a in sorted(gov_asns, key=lambda a: (a["class"], a["asn"])):
            w.writerow({**a, "he_prefixes": " ".join(as_prefixes.get(a["asn"], []))})

    # Central-government CIDRs: RIPE ranges + prefixes announced by central-gov ASNs.
    central = set()
    for g in gov_ranges:
        if g["class"] == "central-government":
            central.update(g["cidrs"].split())
    for a in gov_asns:
        if a["class"] == "central-government":
            central.update(as_prefixes.get(a["asn"], []))
    nets = sorted({ipaddress.ip_network(c, strict=False) for c in central},
                  key=lambda n: (n.version, int(n.network_address), n.prefixlen))
    collapsed = list(ipaddress.collapse_addresses([n for n in nets if n.version == 4])) + \
        list(ipaddress.collapse_addresses([n for n in nets if n.version == 6]))
    (OUT / "gov_ranges.txt").write_text("\n".join(str(n) for n in collapsed) + "\n")

    write_summary(hosts, resolved, ip_hosts, rows, gov_ranges, gov_asns, as_prefixes, collapsed)


def owner(r):
    """Who the address belongs to: the RIPE name that carries the match, else the
    registered org, else the BGP announcer."""
    m = (r.get("match") or "").lower()
    for k in ("org", "descr", "netname"):
        if m and m in (r.get(k) or "").lower():
            return r[k]
    return r.get("org") or r.get("descr") or r.get("netname") or r.get("as_descr") or "?"


def reclassify():
    """Re-apply the current patterns to a previous run's reports (no network)."""
    rows = list(csv.DictReader(open(OUT / "hosts_ips.csv")))
    for r in rows:
        if (r.get("netname") or "").upper() in PLACEHOLDER_NETNAMES or r.get("ripe_range") == "::/0":
            r.update(ripe_range="", netname="", org="", descr="")
        was = r["class"]
        if r["netname"] or r["org"] or r["descr"]:
            cls, why = classify(r["netname"], r["descr"], r["org"], r["as_descr"])
            # earlier runs only kept government labels for Dutch registrations
            if cls in ("central-government", "other-public-sector") and \
                    was not in ("central-government", "other-public-sector"):
                cls, why = was, r["match"]
        else:
            cls, why = classify(r["as_descr"])
            if cls in ("central-government", "other-public-sector") and was == "provider":
                cls, why = was, ""
        r["class"], r["match"] = cls, why
    gov_ranges = []
    for g in csv.DictReader(open(OUT / "gov_ranges.csv")):
        cls, why = classify(g["netname"], g["descr"], g["org"])
        if cls in ("central-government", "other-public-sector"):
            g.update({"class": cls, "match": why, "size": int(g["size"]),
                      "version": 6 if ":" in g["range"] else 4})
            gov_ranges.append(g)
    gov_asns, as_prefixes = [], {}
    for a in csv.DictReader(open(OUT / "gov_asns.csv")):
        cls, why = classify(a["as_name"], a["descr"], a["org"])
        if cls in ("central-government", "other-public-sector"):
            a.update({"class": cls, "match": why})
            gov_asns.append(a)
            as_prefixes[a["asn"]] = a["he_prefixes"].split()
    return rows, gov_ranges, gov_asns, as_prefixes


def write_summary(hosts, resolved, ip_hosts, rows, gov_ranges, gov_asns, as_prefixes, collapsed):
    by_ip_class = {}
    for r in rows:
        by_ip_class[r["ip"]] = r["class"]
    host_class = collections.defaultdict(set)
    for r in rows:
        host_class[r["host"]].add(r["class"])
    hc = collections.Counter()
    for h, cs in host_class.items():
        for c in ("central-government", "other-public-sector", "cloud/cdn", "provider"):
            if c in cs:
                hc[c] += 1
                break
    orgs = collections.Counter()
    for r in rows:
        orgs[(r["class"], owner(r))] += 1
    asn = collections.Counter((r["asn"], r["as_descr"]) for r in rows if r["asn"])
    v4 = sum(1 for ip in ip_hosts if ":" not in ip)
    c4 = [n for n in collapsed if n.version == 4]
    c6 = [n for n in collapsed if n.version == 6]

    L = ["# IP space of the Dutch government scope", "",
         f"Hosts checked: {HOSTS_CHECKED or len(hosts)} (scope roots + subdomains); resolving: "
         f"{len(hosts) if resolved is None else sum(1 for v in resolved.values() if v)}; "
         f"unique addresses: {len(ip_hosts)} "
         f"({v4} IPv4, {len(ip_hosts) - v4} IPv6).", "",
         "Ownership is taken only from registry data that names the body (RIPE "
         "inetnum/inet6num/aut-num, bgp.he.net prefix description).", "",
         "## Where the hosts live", "",
         "| Class | Hosts |", "|---|--:|"]
    for c in ("central-government", "other-public-sector", "cloud/cdn", "provider"):
        L.append(f"| {c} | {hc[c]} |")
    L += ["", "Top network owners (host-address pairs):", "",
          "| Class | Owner (RIPE org / BGP descr) | Pairs |", "|---|---|--:|"]
    for (c, o), n in orgs.most_common(40):
        L.append(f"| {c} | {o[:80]} | {n} |")
    L += ["", "Top origin ASNs (bgp.he.net):", "", "| ASN | Description | Pairs |", "|---|---|--:|"]
    for (a, d), n in asn.most_common(25):
        L.append(f"| {a} | {d[:80]} | {n} |")
    gc = collections.Counter(g["class"] for g in gov_ranges)
    L += ["", "## What the government owns (RIPE registry)", "",
          f"- Government-registered ranges: {gc['central-government']} central government, "
          f"{gc['other-public-sector']} other public sector (`gov_ranges.csv`).",
          f"- Government ASNs: {sum(1 for a in gov_asns if a['class'] == 'central-government')} "
          f"central, {sum(1 for a in gov_asns if a['class'] == 'other-public-sector')} other "
          f"public (`gov_asns.csv`, with the prefixes bgp.he.net shows them announcing).",
          f"- Central government, collapsed: {len(c4)} IPv4 blocks "
          f"({sum(n.num_addresses for n in c4):,} addresses) and {len(c6)} IPv6 blocks "
          f"(`gov_ranges.txt`).", "",
          "Central-government ranges by organisation:", "",
          "| Organisation | Ranges | IPv4 addresses | Scope hosts inside |", "|---|--:|--:|--:|"]
    used = collections.Counter()
    for r in rows:
        used[r["ripe_range"]] += 1
    per = collections.defaultdict(lambda: [0, 0, 0])
    for g in gov_ranges:
        if g["class"] != "central-government":
            continue
        k = g["org"] or g["descr"][:60] or g["netname"]
        per[k][0] += 1
        per[k][1] += g["size"] if g["version"] == 4 else 0
        per[k][2] += used.get(g["range"], 0)
    for k, (n, s, u) in sorted(per.items(), key=lambda kv: -kv[1][1])[:60]:
        L.append(f"| {k[:80]} | {n} | {s:,} | {u} |")
    L += ["", "Central-government ASNs:", "", "| ASN | Name | Organisation | Announced prefixes |",
          "|---|---|---|--:|"]
    for a in gov_asns:
        if a["class"] == "central-government":
            L.append(f"| {a['asn']} | {a['as_name']} | {(a['org'] or a['descr'])[:70]} | "
                     f"{len(as_prefixes.get(a['asn'], []))} |")
    L += ["", "Files: `hosts_ips.csv`, `gov_ranges.csv`, `gov_asns.csv`, `gov_ranges.txt`.", ""]
    (OUT / "summary.md").write_text("\n".join(L))


if __name__ == "__main__":
    main()
