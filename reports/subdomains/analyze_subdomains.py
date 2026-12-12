#!/usr/bin/env python3
"""Analysis of every Rijksoverheid subdomain from the httpx fingerprint run.

Inputs : storage/rijksoverheid/subdomains.txt, reports/fingerprint/httpx_compact.jsonl
Outputs: reports/subdomains/all_subdomains.csv  (one row per subdomain)
         reports/subdomains/stats.json         (all counts used in analysis.md)

    python3 reports/subdomains/analyze_subdomains.py
"""
import collections
import csv
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "reports" / "subdomains"

# --------------------------------------------------------------------------
# Products: name -> (licence, category, wappalyzer names, title regex, server regex)
# Licence: "oss" = open source, "src" = source-available, "com" = commercial.
# --------------------------------------------------------------------------
P = {
    # CMS / websites
    "WordPress": ("oss", "CMS", ["WordPress"], r"wordpress", None),
    "Drupal": ("oss", "CMS", ["Drupal"], r"\bdrupal\b", None),
    "Joomla": ("oss", "CMS", ["Joomla"], r"joomla", None),
    "TYPO3": ("oss", "CMS", ["TYPO3 CMS"], r"typo3", None),
    "DNN Platform": ("oss", "CMS", ["DNN"], None, None),
    "Concrete CMS": ("oss", "CMS", ["Concrete CMS"], None, None),
    "ExpressionEngine": ("oss", "CMS", ["ExpressionEngine"], None, None),
    "Statamic": ("src", "CMS", ["Statamic"], None, None),
    "October CMS": ("src", "CMS", ["October CMS"], None, None),
    "Craft CMS": ("src", "CMS", ["Craft CMS"], None, None),
    "SDL Tridion": ("com", "CMS", ["SDL Tridion"], None, None),
    "Sanity": ("com", "CMS", ["Sanity", "Sanity.io"], None, None),
    "Kontent.ai": ("com", "CMS", ["Kontent.ai"], None, None),
    "Procurios": ("com", "CMS", ["Procurios"], None, None),
    # Wikis / docs / knowledge
    "MediaWiki": ("oss", "Wiki", ["MediaWiki"], r"mediawiki", None),
    "BookStack": ("oss", "Wiki", ["BookStack"], r"bookstack", None),
    "Atlassian Confluence": ("com", "Wiki", ["Atlassian Confluence"], r"confluence", None),
    "Atlassian Jira": ("com", "Issue tracker", ["Atlassian Jira"], r"\bjira\b", None),
    "TOPdesk": ("com", "Service desk", ["TOPdesk"], r"topdesk", None),
    # Identity / access
    "Keycloak": ("oss", "Identity", ["Keycloak"], r"keycloak", None),
    "SimpleSAMLphp": ("oss", "Identity", ["SimpleSAMLphp"], r"simplesamlphp", None),
    "A-Select": ("oss", "Identity", [], r"a-select", None),
    # Remote access / gateways
    "F5 BIG-IP": ("com", "Gateway / remote access", ["F5 BigIP"], r"big-?ip", r"^bigip"),
    "Citrix NetScaler / Gateway": ("com", "Gateway / remote access", ["Citrix"],
                                   r"netscaler|citrix|access gateway", None),
    "OpenVPN Access Server": ("com", "Gateway / remote access", [],
                              r"access server client portal|openvpn", r"openvpn-as"),
    "Omnissa / VMware Horizon": ("com", "Gateway / remote access", [], r"omnissa horizon|vmware horizon", None),
    "Parallels RAS": ("com", "Gateway / remote access", [], r"parallels client", None),
    "Ivanti": ("com", "Gateway / remote access", [], r"ivanti", None),
    "Microsoft Exchange / OWA": ("com", "Mail / collaboration", ["Outlook Web App"], r"^outlook$", None),
    # Dev / ops
    "GitLab": ("oss", "DevOps", ["GitLab"], r"\bgitlab\b", None),
    "Forgejo": ("oss", "DevOps", ["Forgejo"], r"forgejo", None),
    "Jenkins": ("oss", "DevOps", ["Jenkins"], r"\bjenkins\b", None),
    "SonarQube": ("oss", "DevOps", ["SonarQube"], r"sonarqube", None),
    "Sonatype Nexus Repository": ("oss", "DevOps", [], r"nexus repository", None),
    "Harbor": ("oss", "DevOps", ["Harbor"], r"^harbor$", None),
    "Grafana": ("oss", "Monitoring", ["Grafana"], r"\bgrafana\b", None),
    "Matomo": ("oss", "Analytics", [], r"matomo|piwik", None),
    "Umami": ("oss", "Analytics", [], r"^umami$", None),
    "Plausible": ("oss", "Analytics", [], r"plausible", None),
    "Apache APISIX": ("oss", "API gateway", ["Apache APISIX"], None, None),
    "Swagger UI / ReDoc (API docs)": ("oss", "API docs", ["Swagger UI", "ReDoc"], r"swagger|redoc", None),
    "IBM DataPower": ("com", "API gateway", ["IBM DataPower"], None, None),
    # Data science
    "RStudio Server": ("oss", "Data science", [], r"rstudio", r"^rstudio"),
    "JupyterHub": ("oss", "Data science", [], r"jupyter", None),
    "Streamlit": ("oss", "Data science", ["Streamlit"], r"^streamlit$", None),
    "Node-RED": ("oss", "Data science", ["Node-RED"], r"node-red", None),
    "n8n": ("src", "Data science", [], r"\bn8n\b", None),
    "MinIO": ("oss", "Storage", [], r"\bminio\b", None),
    "Nextcloud": ("oss", "File sharing", ["Nextcloud"], r"nextcloud", None),
    "ownCloud": ("oss", "File sharing", ["ownCloud"], r"owncloud", None),
    "Microsoft Power BI": ("com", "BI", ["Microsoft Power BI"], None, None),
    # Collaboration
    "Mattermost": ("oss", "Chat / video", ["Mattermost"], r"mattermost", None),
    "Matrix Synapse": ("oss", "Chat / video", [], r"synapse is running", None),
    "Jitsi Meet": ("oss", "Chat / video", ["Jitsi"], r"jitsi", None),
    "Moodle": ("oss", "LMS", ["Moodle"], r"\bmoodle\b", None),
    # Research / heritage / GIS
    "Textannoviz": ("oss", "Research", [], r"textannoviz", None),
    "Dataverse": ("oss", "Research", [], r"dataverse", None),
    "DSpace": ("oss", "Research", ["DSpace"], r"dspace", None),
    "CKAN": ("oss", "Open data", ["Ckan"], r"\bckan\b", None),
    "GeoServer": ("oss", "GIS", [], r"geoserver", None),
    "Elsevier Pure": ("com", "Research", [], r"\bpure\b", None),
    # Low-code / platforms
    "Mendix": ("com", "Low-code", ["Mendix"], r"^mendix$", None),
    "Betty Blocks": ("com", "Low-code", ["Betty Blocks"], None, None),
    "xxllnc Zaken": ("com", "Case management", [], r"xxllnc", None),
    "Momice": ("com", "Events", ["Momice"], None, None),
    "Oracle WebLogic": ("com", "App server", ["Oracle WebLogic Server"], r"error 404--not found", None),
    "Apache Tomcat": ("oss", "App server", ["Apache Tomcat"], r"apache tomcat|http status \d{3} –", None),
    "Plesk": ("com", "Hosting panel", ["Plesk"], r"plesk", None),
    "cPanel": ("com", "Hosting panel", ["cPanel"], r"cpanel", None),
}
PRODUCTS = {k: (lic, cat, set(n), re.compile(t, re.I) if t else None,
                re.compile(s, re.I) if s else None)
            for k, (lic, cat, n, t, s) in P.items()}

HOSTING = [  # (label, wappalyzer names, server regex)
    ("Microsoft Azure", {"Azure", "Azure Front Door", "Azure Edge Network", "Azure Monitor"},
     r"microsoft-azure"),
    ("Amazon Web Services", {"Amazon Web Services", "Amazon CloudFront", "Amazon S3", "Amazon ELB",
                             "Amazon ALB"}, r"awselb|cloudfront|amazons3"),
    ("Cloudflare", {"Cloudflare", "Cloudflare Bot Management"}, r"cloudflare"),
    ("Google Cloud", {"Google Cloud", "Google Cloud CDN", "Google Cloud Load Balancing"}, r"^gws|google"),
    ("Akamai", {"Akamai", "Akamai Bot Manager"}, r"akamai"),
    ("Fastly", {"Fastly"}, r"fastly"),
    ("GitHub Pages", {"GitHub Pages"}, r"github\.com"),
    ("Netlify / Vercel", {"Netlify", "Vercel"}, r"netlify|vercel"),
]
HOSTING = [(l, n, re.compile(s, re.I)) for l, n, s in HOSTING]

ENV = re.compile(r"(^|[.-])(acc|acceptatie|accept|acpt|acp|test|tst|tst\d|dev|develop|ontw|ontwikkel|"
                 r"ontwikkeling|staging|stage|stg|preprod|pre-prod|pre|preview|demo|sandbox|zandbak|"
                 r"poc|perf|beta|proeftuin|uat|qa)(\d*)([.-]|$)", re.I)
INTERESTING_TITLES = [
    ("Directory listing", r"^index of /"),
    ("Default server page", r"iis windows server|test page for the http server|web server's default page|"
                            r"domain default page|welcome to nginx|apache2 .*default page|it works"),
    ("Default cloud page", r"azure function app is up|azure web app|web app - unavailable"),
    ("Framework error page", r"error report|whitelabel error|stack trace|traceback"),
]
INTERESTING_TITLES = [(l, re.compile(r, re.I)) for l, r in INTERESTING_TITLES]

# End-of-life versions worth flagging (version prefix -> note). Distro packages
# (RHEL, Ubuntu) backport fixes, so these mark *candidates*, not confirmed vulns.
EOL = {
    "PHP": [("5.", "EOL 2018"), ("7.", "EOL Nov 2022"), ("8.0", "EOL Nov 2023"), ("8.1", "EOL Dec 2025")],
    "jQuery": [("1.", "<3.5: XSS CVE-2020-11022/11023"), ("2.", "<3.5: XSS CVE-2020-11022/11023"),
               ("3.0", "<3.5: XSS CVE-2020-11022/11023"), ("3.1", "<3.5: XSS CVE-2020-11022/11023"),
               ("3.2", "<3.5: XSS CVE-2020-11022/11023"), ("3.3", "<3.5: XSS CVE-2020-11022/11023"),
               ("3.4", "<3.5: XSS CVE-2020-11022/11023")],
    "AngularJS": [("", "EOL Jan 2022")],
    "Bootstrap": [("3.", "EOL Jul 2019"), ("4.", "EOL Jan 2023")],
    "Apache HTTP Server": [("2.2", "EOL 2018"), ("2.4.2", "2.4.2x (2017-18)"), ("2.4.3", "2.4.3x (2018-19)"),
                           ("2.4.4", "2.4.4x (2019-21)")],
    "Nginx": [("1.1", "<=1.19 (2021 or older)")],
    "Microsoft ASP.NET": [("2.0", "ASP.NET 2.0"), ("1.", "ASP.NET 1.x")],
    "OpenSSL": [("1.0", "EOL 2019"), ("1.1", "EOL Sep 2023")],
    "Drupal": [("7", "EOL Jan 2025"), ("8", "EOL Nov 2021"), ("9", "EOL Nov 2023")],
}


def port_of(r):
    if r.get("port"):
        return str(r["port"])
    u = urlsplit(r.get("url") or "")
    return str(u.port or (443 if u.scheme == "https" else 80))


def root(h):
    return ".".join(h.split(".")[-2:])


def main():
    # Every host of the scope: root domains, discovered subdomains, and the www.
    # host of a root when it answered (most roots only exist as www).
    roots = {l.strip().lower() for l in open(ROOT / "scope/rijksoverheid.txt") if l.strip()}
    subs = {l.strip().lower() for l in open(ROOT / "storage/rijksoverheid/subdomains.txt")
            if l.strip()} | roots
    # A host can answer on several ports: keep the best endpoint as primary
    # (2xx over 3xx/4xx, 443 over others) and merge tech/titles of all of them.
    endpoints = collections.defaultdict(list)
    for l in open(ROOT / "reports/fingerprint/httpx_compact.jsonl"):
        r = json.loads(l)
        h = (r.get("h") or "").lower().split(":")[0]
        if h:
            endpoints[h].append(r)
    subs = sorted(subs | {h for h in endpoints if h.startswith("www.") and h[4:] in roots})
    live = {}
    for h, eps in endpoints.items():
        eps.sort(key=lambda r: (str(r.get("sc") or 9)[0], str(r.get("port") or "443") != "443"))
        prim = dict(eps[0])
        prim["tech"] = sorted({t for r in eps for t in r.get("tech") or []})
        prim["titles"] = [(r.get("t") or "").strip() for r in eps]
        prim["ports"] = sorted({port_of(r) for r in eps})
        live[h] = prim

    st = collections.defaultdict(collections.Counter)
    ex = collections.defaultdict(lambda: collections.defaultdict(list))
    rows = []

    def add(section, key, host):
        st[section][key] += 1
        if len(ex[section][key]) < 5:
            ex[section][key].append(host)

    for h in subs:
        r = live.get(h)
        env = "non-prod" if ENV.search(h.split(".", 1)[0]) or ENV.search(h) else "prod/unknown"
        row = {"host": h, "root": root(h), "env": env, "live": bool(r), "ports": "", "status": "", "title": "",
               "server": "", "products": "", "hosting": "", "flags": "", "tech": ""}
        add("env_all", env, h)
        add("by_root_all", root(h), h)
        if not r:
            rows.append(row)
            continue
        tech = [t.split(":")[0] for t in r.get("tech") or []]
        vers = {t.split(":")[0]: t.split(":", 1)[1] for t in r.get("tech") or [] if ":" in t}
        title = (r.get("t") or "").strip()
        srv = (r.get("srv") or "").strip()
        sc = r.get("sc")
        add("status", str(sc), h)
        add("status_class", f"{str(sc)[0]}xx" if sc else "none", h)
        add("env_live", env, h)
        add("by_root_live", root(h), h)

        prods = []
        for name, (lic, cat, names, trx, srx) in PRODUCTS.items():
            if set(tech) & names or (trx and any(trx.search(t) for t in r.get("titles") or [title])) \
                    or (srx and srx.search(srv)):
                prods.append(name)
                add("product", name, h)
                add("category", cat, h)
                add(f"licence_{lic}", name, h)
                if env == "non-prod":
                    add("product_nonprod", name, h)
        if "TOPdesk" not in prods and "topdesk" in h and sc == 200:
            prods.append("TOPdesk")
            add("product", "TOPdesk", h); add("category", "Service desk", h); add("licence_com", "TOPdesk", h)

        hosting = [label for label, names, srx in HOSTING if set(tech) & names or srx.search(srv)]
        for x in hosting:
            add("hosting", x, h)
        if not hosting:
            add("hosting", "self-hosted / other", h)

        s = srv.split("/")[0].split(" ")[0].lower() if srv else ""
        web = next((w for w in ["nginx", "apache", "microsoft-iis", "openresty", "caddy", "envoy",
                                "istio-envoy", "kestrel", "uvicorn", "litespeed", "bigip",
                                "microsoft-httpapi"] if s.startswith(w)), s or "(hidden)")
        add("webserver", web, h)

        flags = []
        for label, rx in INTERESTING_TITLES:
            if rx.search(title):
                flags.append(label); add("flag", label, h)
        if sc == 401:
            flags.append("HTTP auth prompt"); add("flag", "HTTP auth prompt", h)
        if srv and re.search(r"\d+\.\d+", srv):
            flags.append("Version in Server header"); add("flag", "Version in Server header", h)
        for t, v in vers.items():
            for prefix, note in EOL.get(t, []):
                if v.startswith(prefix) and v not in ("-", ""):
                    flags.append(f"{t} {v} ({note})")
                    add("eol", f"{t} {v.split('.')[0] if t == 'Drupal' else v} — {note}", h)
                    add("eol_product", t, h)
                    break
        if env == "non-prod" and sc == 200:
            add("flag", "Non-prod environment answering 200", h)

        for t in tech:
            add("tech", t, h)
        for p in r.get("ports") or []:
            add("port", p, h)
        row.update(ports=" ".join(r.get("ports") or []), status=sc, title=title[:120], server=srv, products="; ".join(prods),
                   hosting="; ".join(hosting), flags="; ".join(flags), tech="; ".join(tech))
        rows.append(row)

    with open(OUT / "all_subdomains.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    json.dump({"total": len(subs), "live": sum(1 for r in rows if r["live"]),
               "roots": len({r["root"] for r in rows}),
               "counts": {k: dict(v.most_common()) for k, v in st.items()},
               "examples": {k: {kk: vv for kk, vv in v.items()} for k, v in ex.items()}},
              open(OUT / "stats.json", "w"), indent=1)


if __name__ == "__main__":
    main()
