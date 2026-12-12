# Open-source applications on Rijksoverheid hosts

Source: `reports/subdomains/all_subdomains.csv` (httpx fingerprint of every root domain, `www.` host
and discovered subdomain on ports 80/443/8080/8443; 10,591 of 20,342 hosts answered). Products are
identified from Wappalyzer fingerprints plus page titles, using a curated product list
(`reports/subdomains/analyze_subdomains.py`). JS libraries, frameworks, web/app servers, proxies,
CDNs, plugins and analytics trackers are excluded.

| # | Application | Hosts | Root domains | GitHub | Example hosts |
|--:|---|--:|--:|---|---|
| 1 | WordPress | 207 | 72 | https://github.com/WordPress/WordPress (dev: WordPress/wordpress-develop) | aantekeningen-abbesteech.huygens.knaw.nl, accept.digitaleoverheid.nl |
| 2 | Drupal | 187 | 121 | https://github.com/drupal/drupal (mirror of git.drupalcode.org) | acc-dictu.toegankelijkheidsverklaring.nl, acc-wetten.rvo.nl |
| 3 | Keycloak | 23 | 10 | https://github.com/keycloak/keycloak | auth-iam.mijnoctrooi.mypage.rvo.nl, auth.acceptatie.cbs.nl |
| 4 | GitLab | 10 | 3 | https://github.com/gitlabhq/gitlabhq (mirror of gitlab.com/gitlab-org/gitlab) | git.dfront.rijkscloud.nl, git.iaas.rijkscloud.nl |
| 5 | Grafana | 10 | 3 | https://github.com/grafana/grafana | app-grafa01.hex.tno.nl, app-veldwerk01.hex.tno.nl |
| 6 | RStudio Server | 10 | 1 | https://github.com/rstudio/rstudio | rstudio.cursus.rijkscloud.nl, rstudio.datalab-2.ocw.rijkscloud.nl |
| 7 | Statamic | 9 | 8 | https://github.com/statamic/cms (source-available) | materiaal.monozakelijk.nl, organisaties.doemeemetmdt.nl |
| 8 | JupyterHub | 9 | 1 | https://github.com/jupyterhub/jupyterhub | jupyter.cursus.rijkscloud.nl, jupyter.datalab-2.ocw.rijkscloud.nl |
| 9 | Matomo | 7 | 5 | https://github.com/matomo-org/matomo | analytics-radius.raadvanstate.nl, matomo.cip-overheid.nl |
| 10 | Nextcloud | 7 | 3 | https://github.com/nextcloud/server | nc.rivm.rijkscloud.nl, nextcloud.acc.irealisatie.nl |
| 11 | MediaWiki | 6 | 4 | https://github.com/wikimedia/mediawiki | kennis-redactie.waterschaplimburg.nl, prisma.minbzk.nl |
| 12 | Jitsi Meet | 5 | 4 | https://github.com/jitsi/jitsi-meet | gn2.meet.rijkscloud.nl, gn3.meet.rijkscloud.nl |
| 13 | Textannoviz | 5 | 1 | https://github.com/knaw-huc/textannoviz | brederode.huygens.knaw.nl, edition.suriano.huygens.knaw.nl |
| 14 | Moodle | 4 | 4 | https://github.com/moodle/moodle | academy.cbs.nl, leeromgeving.leerportaalienw.nl |
| 15 | DNN Platform | 4 | 3 | https://github.com/dnnsoftware/Dnn.Platform | bedrijfskleding.dji.nl, kleding.nipv.nl |
| 16 | GeoServer | 3 | 2 | https://github.com/geoserver/geoserver | data.geo.cultureelerfgoed.nl, geoserver.limburg.nl |
| 17 | Sonatype Nexus Repository | 3 | 2 | https://github.com/sonatype/nexus-public | downloads.hansken.org, nexus-docker.aerius.nl |
| 18 | Matrix Synapse | 3 | 1 | https://github.com/element-hq/synapse | matrix.ix.rijkscloud.nl, matrix.perfprd1.rijkscloud.nl |
| 19 | ownCloud | 3 | 1 | https://github.com/owncloud/core | acc.bestandenpostbus.nl, bestandenpostbus.nl |
| 20 | BookStack | 2 | 2 | https://github.com/BookStackApp/BookStack | kennisbank.awti.nl, wiki.logisticslabs.tno.nl |
| 21 | Concrete CMS | 2 | 2 | https://github.com/concretecms/concretecms | www.gwbeheergooi.nl, www.samenbouwenaanbereikbaarheid.nl |
| 22 | Jenkins | 2 | 2 | https://github.com/jenkinsci/jenkins | fan-ci.sensorlab.tno.nl, mgmt.aerius.nl |
| 23 | Joomla | 2 | 2 | https://github.com/joomla/joomla-cms | cebustaheerlen.cbs.nl, mpc-vdaf.tropomi.eu |
| 24 | Mattermost | 2 | 2 | https://github.com/mattermost/mattermost | chat.ncsc.nl, mattermost.aerius.nl |
| 25 | MinIO | 2 | 2 | https://github.com/minio/minio | minio.clustertool.tno.nl, minio.labs.dans.knaw.nl |

Also seen: Forgejo (2, no), Node-RED (2, node-red/node-red), October CMS (2, octobercms/october), SimpleSAMLphp (2, simplesamlphp/simplesamlphp), Streamlit (2, streamlit/streamlit), and on one host each: CKAN (ckan/ckan), TYPO3 (TYPO3/typo3), DSpace (DSpace/DSpace), Dataverse (IQSS/dataverse), Harbor (goharbor/harbor), SonarQube (SonarSource/sonarqube), Umami (umami-software/umami), Plausible (plausible/analytics), ExpressionEngine (ExpressionEngine/ExpressionEngine).

Left out on purpose: Apache Tomcat (64 hosts, application server), Apache APISIX (4, API gateway),
Swagger UI / ReDoc (7, API documentation bundles), WordPress plugins, and Matomo/Snowplow trackers
on sites that only embed a tracker hosted elsewhere.

## Limits

- Landing page only: apps on a sub-path (`/zabbix`, `/grafana`), on other ports, or behind
  SSO/WAF/NetScaler/BIG-IP pages are not seen. No Zabbix was detected.
- The Wappalyzer open-source flag is incomplete (MediaWiki, Moodle, ownCloud, Jenkins carry
  none), so licences here come from the curated list, not the flag.
- Statamic and October CMS (v2+) are source-available rather than OSI open source.
