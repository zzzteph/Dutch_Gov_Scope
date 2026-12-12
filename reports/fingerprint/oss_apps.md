# Open-source applications on Rijksoverheid subdomains

Source: `httpx -td -title` against `storage/rijksoverheid/subdomains.txt`
(18,175 hosts, 8,449 answered; run 48957710556, 2026-12-12). Only the landing page
of each host was fetched. Detection combines Wappalyzer fingerprints (open-source
flag from the Wappalyzer database) with page-title matches. JS libraries, frameworks,
web/app servers, proxies, CDNs, plugins and analytics trackers are excluded.
Raw data: `httpx_compact.jsonl`.

| # | Application | Hosts | Root domains | GitHub | Example hosts |
|--:|---|--:|--:|---|---|
| 1 | WordPress | 179 | 49 | https://github.com/WordPress/WordPress (dev: WordPress/wordpress-develop) | accept.digitaleoverheid.nl, extern.formulierdus-i.nl |
| 2 | Drupal | 162 | 100 | https://github.com/drupal/drupal (mirror of git.drupalcode.org) | acc-wetten.rvo.nl, acc.broloket.nl |
| 3 | Keycloak | 23 | 10 | https://github.com/keycloak/keycloak | auth.acceptatie.cbs.nl, gisauth-acc.dictu.nl |
| 4 | Grafana | 10 | 3 | https://github.com/grafana/grafana | grafana.cruksregister.nl, grafana-acc.vm-02.azure.grid.rws.nl |
| 5 | GitLab CE | 10 | 3 | https://github.com/gitlabhq/gitlabhq (mirror of gitlab.com/gitlab-org/gitlab) | git.iaas.rijkscloud.nl, gitlab.bioinf.nioo.knaw.nl |
| 6 | RStudio Server | 10 | 1 | https://github.com/rstudio/rstudio | rstudio.datalab-2.ocw.rijkscloud.nl |
| 7 | JupyterHub | 9 | 1 | https://github.com/jupyterhub/jupyterhub | jupyter.datalab-2.ocw.rijkscloud.nl |
| 8 | Statamic | 8 | 7 | https://github.com/statamic/cms | samenbeterdoejemee.nl, materiaal.monozakelijk.nl |
| 9 | Nextcloud | 8 | 4 | https://github.com/nextcloud/server | nextcloud.irealisatie.nl, nc.rivm.rijkscloud.nl |
| 10 | Matomo (server) | 7 | 5 | https://github.com/matomo-org/matomo | matomo.cip-overheid.nl, stats.duo.rijkscloud.nl |
| 11 | Textannoviz | 6 | 1 | https://github.com/knaw-huc/textannoviz | brederode.huygens.knaw.nl |
| 12 | Jitsi Meet | 4 | 3 | https://github.com/jitsi/jitsi-meet | gn2.meet.rijkscloud.nl, video.beeldbellen.dji.nl |
| 13 | Mattermost | 3 | 3 | https://github.com/mattermost/mattermost | chat.ncsc.nl, mattermost.aerius.nl |
| 14 | GeoServer | 3 | 2 | https://github.com/geoserver/geoserver | data.geo.cultureelerfgoed.nl, geoserver.limburg.nl |
| 15 | Sonatype Nexus Repository OSS | 3 | 2 | https://github.com/sonatype/nexus-public | nexus.aerius.nl, downloads.hansken.org |
| 16 | DNN Platform | 3 | 2 | https://github.com/dnnsoftware/Dnn.Platform | kleding.nipv.nl, bedrijfskleding.dji.nl |
| 17 | Matrix Synapse | 3 | 1 | https://github.com/element-hq/synapse | matrix.ix.rijkscloud.nl |
| 18 | BookStack | 2 | 2 | https://github.com/BookStackApp/BookStack | kennisbank.awti.nl, wiki.logisticslabs.tno.nl |
| 19 | MinIO | 2 | 2 | https://github.com/minio/minio | minio.clustertool.tno.nl, minio.labs.dans.knaw.nl |
| 20 | Joomla | 2 | 2 | https://github.com/joomla/joomla-cms | cebustaheerlen.cbs.nl |
| 21 | Forgejo | 2 | 1 | no GitHub repo: https://codeberg.org/forgejo/forgejo | code.overheid.nl |
| 22 | SimpleSAMLphp | 2 | 1 | https://github.com/simplesamlphp/simplesamlphp | rwskennisplatform.rws.nl |
| 23 | October CMS | 2 | 1 | https://github.com/octobercms/october | waarzitwatin.nl |
| 24 | Streamlit | 2 | 1 | https://github.com/streamlit/streamlit | assistent.cbs.nl, gecko.cbs.nl |
| 25 | Node-RED | 2 | 1 | https://github.com/node-red/node-red | csep.rivm.nl, csep2.rivm.nl |

Seen on one host each: CKAN (ckan/ckan), TYPO3 (TYPO3/typo3), DSpace (DSpace/DSpace),
Dataverse (IQSS/dataverse), Harbor (goharbor/harbor), SonarQube (SonarSource/sonarqube),
pgAdmin (pgadmin-org/pgadmin4), n8n (n8n-io/n8n), Umami (umami-software/umami),
Plausible (plausible/analytics), Craft CMS (craftcms/cms), Concrete CMS
(concretecms/concretecms), ExpressionEngine (ExpressionEngine/ExpressionEngine).

Left out on purpose: Apache Tomcat (4 hosts, app server), Swagger UI (5 hosts, a JS bundle),
WordPress plugins (WPML, Polylang, Yoast), and Matomo/Snowplow trackers on sites that only
embed a tracker hosted elsewhere.

## Limits

- Landing page only: apps on a sub-path (`/zabbix`, `/grafana`), on non-standard ports, or
  behind SSO/WAF/NetScaler/BIG-IP pages are not seen. No Zabbix was detected this way.
- 9,726 of the 18,175 subdomains did not answer on 80/443.
- Licences: Statamic, October CMS (v2+), Craft CMS and n8n are source-available rather than
  OSI open source; Wappalyzer still flags them as open source.
