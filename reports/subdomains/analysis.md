# Analysis of all Rijksoverheid subdomains

Data: `storage/rijksoverheid/subdomains.txt` (18,123 unique subdomains under 929 root
domains), fingerprinted on 2026-12-12 with `httpx -td -title -server` (landing page only,
ports 80/443; see `reports/fingerprint/`). Per-subdomain results: `all_subdomains.csv`.
All counts: `stats.json`. Regenerate with `python3 reports/subdomains/analyze_subdomains.py`.

## 1. Coverage

| | Subdomains |
|---|--:|
| Total | 18,123 |
| Answer on HTTP/HTTPS | 8,435 (47%) |
| No answer (no DNS, no web service, or filtered) | 9,688 (53%) |

Status of the 8,435 that answer: **2xx 3,592**, 3xx 2,537, 4xx 2,080 (403: 926, 404: 762,
401: 257), 5xx 226.

Largest organisations by subdomain count (all / answering):

| Root domain | All | Answering |
|---|--:|--:|
| tno.nl | 1,938 | 293 |
| knaw.nl | 1,357 | 628 |
| rijkscloud.nl | 866 | 123 |
| belastingdienst.nl | 843 | 127 |
| rws.nl | 812 | 202 |
| overheid.nl | 604 | 352 |
| rdw.nl | 568 | 269 |
| rivm.nl | 408 | 269 |
| rvo.nl | 299 | 128 |
| dictu.nl | 258 | 62 |
| cbs.nl | 251 | 180 |

## 2. Environments

Hostnames with an acceptance/test/dev/staging/demo marker (`acc`, `acceptatie`, `test`,
`tst`, `dev`, `ontw`, `staging`, `preprod`, `demo`, `poc`, `beta`, `uat`, ...):

- 3,640 of 18,123 subdomains (20%) are non-production by name; 1,499 of them answer.
- **403 non-production hosts return 200**, i.e. a working test/acceptance app reachable from
  the internet (e.g. acc-auth.rivm.nl, acc-deformatieviewer.rws.nl, acc-ddapi-wkp.rws.nl).
- Products most often seen on non-prod hosts: F5 BIG-IP (42), Drupal (12), WordPress (11),
  Keycloak (8), Plesk (8), Citrix (6), Oracle WebLogic (6).

## 3. Hosting and edge

| Hosting / CDN | Hosts |
|---|--:|
| Self-hosted / other (incl. Dutch providers and gov data centres) | 7,568 |
| Microsoft Azure (App Gateway, Front Door, App Service) | 363 |
| Cloudflare | 244 |
| Amazon Web Services | 215 |
| Google Cloud | 54 |
| Akamai / Fastly / GitHub Pages / Netlify+Vercel | 13 / 11 / 11 / 9 |

Web servers (Server header): hidden 3,601, nginx 1,952, Apache 819, IIS 271, Azure
Application Gateway 186, Cloudflare 178, Microsoft-HTTPAPI 174, F5 BigIP 129, AWS ELB 61,
OpenResty 50, Istio/Envoy 78, Caddy 38, uvicorn 33, Kestrel 23.

## 4. Products on the subdomains (open source and commercial)

| Product | Hosts | Licence | Category |
|---|--:|---|---|
| WordPress | 179 | OSS | CMS |
| F5 BIG-IP (APM/ASM pages) | 166 | commercial | Gateway |
| Drupal | 162 | OSS | CMS |
| Citrix NetScaler / Gateway | 79 | commercial | Gateway / remote access |
| Plesk | 75 | commercial | Hosting panel |
| Apache Tomcat | 48 | OSS | App server |
| Mendix | 28 | commercial | Low-code |
| Keycloak | 23 | OSS | Identity |
| Microsoft Power BI (embedded) | 21 | commercial | BI |
| Oracle WebLogic | 20 | commercial | App server |
| TOPdesk | 15 | commercial | Service desk |
| SDL Tridion | 14 | commercial | CMS |
| OpenVPN Access Server | 14 | commercial | VPN |
| Parallels RAS | 12 | commercial | Remote access |
| Microsoft Exchange / OWA | 11 | commercial | Mail |
| Momice | 11 | commercial | Events |
| Grafana / GitLab / RStudio Server | 10 each | OSS | Monitoring / DevOps / Data science |
| IBM DataPower | 9 | commercial | API gateway |
| JupyterHub | 9 | OSS | Data science |
| Nextcloud / Statamic / xxllnc Zaken | 8 each | OSS / source-available / commercial | |
| Matomo / Swagger UI+ReDoc | 7 each | OSS | Analytics / API docs |
| MediaWiki / Textannoviz / Omnissa Horizon | 6 each | OSS / OSS / commercial | |
| Moodle, Apache APISIX, Elsevier Pure, Confluence, Jitsi Meet | 4 each | | |
| ownCloud, DNN, Mattermost, GeoServer, Nexus, Synapse, Jira, Ivanti, Sanity, cPanel, A-Select | 3 each | | |

By category: CMS 380, gateways/remote access 280, hosting panels 78, app servers 68,
low-code 30, identity 28, data science 24, BI 21, DevOps 19, service desk 15.

Remote-access entry points (worth knowing for scope, not findings by themselves):
Citrix (e.g. acc-werkplek.rws.nl, applicaties.politieacademie.nl), OpenVPN AS
(vpn.bzkprd.odc-noord.nl, remote.summitonline.uwv.nl), Parallels RAS (nin.knaw.nl),
Omnissa Horizon, Ivanti, Outlook Web App.

## 5. Exposure signals

| Signal | Hosts | Examples |
|---|--:|---|
| Version number in `Server` header | 714 | a-web-plesk81.tno.nl |
| Non-prod host answering 200 | 403 | acc-bergerselect.rws.nl |
| HTTP auth prompt (401) | 257 | acc-cms.projects.rvo.nl, acc.api.p-direkt.nl |
| Default web-server page (IIS, Apache, RHEL test page) | 63 | ags.rijkswaterstaat.nl, atlas.odmh.nl |
| Default cloud page (Azure App Service / Functions) | 19 | bos-api.rdw.nl, ftp.dji.nl |
| Directory listing (`Index of /`) | 5 | downloads.rijkswaterstaatdata.nl, etl.rijkswaterstaat.nl, shiny.hr-ienw.rijkscloud.nl, va31.dans.knaw.nl, mail.opwegnaarseb.nl |
| Framework error page | 2 | secure.huygens.knaw.nl (Apache Tomcat/6.0.24 error report) |

## 6. Outdated / end-of-life software (detected versions)

Distribution packages (RHEL, Ubuntu) backport security fixes, so these are candidates
to check, not confirmed vulnerabilities.

| Software | Hosts | Most common versions |
|---|--:|---|
| jQuery < 3.5 (XSS CVE-2020-11022/11023) | 98 | 1.4.1 (24, mostly huygens.knaw.nl), 3.3.1 (16), 3.0.0 (10) |
| Bootstrap 3.x / 4.x (EOL) | 62 | 3.4.1 (19), 3.3.6 (11), 3.0.0 (10) |
| Apache httpd 2.4.2x–2.4.4x | 29 | 2.4.29 Ubuntu 18.04 (17, flevoland.nl), 2.4.37 RHEL 8 (12) |
| PHP < 8.2 (EOL) | 14 | 7.4.33 (8, huygens.knaw.nl), 8.1.34 (4), 7.3.33, 8.0.30 |
| OpenSSL 1.1.1 (EOL Sep 2023) | 10 | 1.1.1k (RHEL 8) |
| Drupal 7 / 9 (EOL) | 5 | Drupal 7: acc.lees-rijk.nl, c3surf.knmi.nl, zalen.huc.knaw.nl |
| nginx ≤ 1.19 | 3 | 1.18.0 |
| Apache Tomcat 6.0.24 (EOL 2016) | 1 | secure.huygens.knaw.nl |

## 7. Limits

- One request per host to the landing page on 80/443. Anything on another port, on a
  sub-path, or behind a login/SSO/BIG-IP/NetScaler page is not identified.
- 9,688 subdomains did not answer: many are DNS-only names (mail, autodiscover, VPN,
  internal records) or no longer exist. The subdomain refresh scan that should update the
  list failed earlier and has not been re-run yet.
- Product detection uses Wappalyzer fingerprints plus page titles; generic titles
  ("Login") are only attributed when the hostname is explicit (TOPdesk).
