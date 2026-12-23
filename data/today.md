# depweather forecast, 2026-12-23

Vulnerabilities published in the last 7 days for 149 popular open-source packages, generated 2026-12-23T22:56:56Z by https://depweather.com from OSV, CISA KEV, FIRST EPSS and NVD data. Severity comes from the upstream advisory.

## Numbers

- Popular packages with a new advisory this week: 15 of 149
- Added to the CISA Known Exploited Vulnerabilities catalog this week (all vendors): 41
- New CVEs in NVD today (UTC): 669
- CVEs published in 2026-12 so far: 17,932 (same month last year: 5,491)

## By ecosystem

### Packagist

- **Drupal core (drupal/core)**: 1 advisory, worst actively exploited (CISA KEV); fixed in 10.6.24, 11.4.15, 11.5.1, 12.0.1. Example: [DRUPAL-CORE-2026-020](https://osv.dev/vulnerability/DRUPAL-CORE-2026-020) The Drupal core JSON:API module generates an API server that implements the JSON:API specification, allowing Drupal data to be accessed over web services.
- **Guzzle (guzzlehttp/guzzle)**: 1 advisory, worst medium; fixed in 8.5.5. Example: [GHSA-2g6w-c7gx-fxj8](https://osv.dev/vulnerability/GHSA-2g6w-c7gx-fxj8) Guzzle: Reparsed URI string can bypass host-based checks

### Runtimes & servers

- **Node.js (node)**: 18 advisories, worst critical; fixed in 26.15.1, 22.24.0, 24.24.0, 26.15.0. Example: [BIT-node-2026-143945](https://osv.dev/vulnerability/BIT-node-2026-143945) Node.js is vulnerable to remote code execution via memory corruption in JSON.parse() of malformed nested input
- **Tomcat**: 17 advisories, worst critical; fixed in 9.0.125, 10.1.63, 11.0.30, 9.0.45. Example: [BIT-tomcat-2026-94232](https://osv.dev/vulnerability/BIT-tomcat-2026-94232) Apache Tomcat: Absolute domain name bypass of strict SNI validation
- **Apache httpd (apache)**: 14 advisories, worst critical; fixed in 2.4.72. Example: [BIT-apache-2026-137827](https://osv.dev/vulnerability/BIT-apache-2026-137827) Apache HTTP Server: mod_http2 RCE via host name lookups
- **MongoDB**: 8 advisories, worst critical; fixed in 7.0.48, 8.0.37, 8.3.16, 9.0.7. Example: [BIT-mongodb-2026-120808](https://osv.dev/vulnerability/BIT-mongodb-2026-120808) Certificate Validation Bypass via IPv6 trust-result skip in macOS TLS client
- **Java (OpenJDK) (java)**: 2 advisories, worst critical; fixed in 1.8.513-5-0, 11.0.33-1115-0, 17.0.21-1115-0, 21.0.13-1115-0 and more. Example: [BIT-java-2026-91403](https://osv.dev/vulnerability/BIT-java-2026-91403) Vulnerability in the Oracle Java SE, Oracle GraalVM for JDK, Oracle GraalVM Enterprise Edition product of Oracle Java SE (component: JSSE).  Supported versions that are affected are Oracle Java SE: 8u511, 8u511-perf, 11.0.33, 17.0.21, 21.0.13, 25.0.5, 27.0.1; Oracle GraalVM for JDK: 17.0.21 and  21.
- **nginx**: 6 advisories, worst medium; fixed in 1.30.9, 1.31.11. Example: [BIT-nginx-2026-141138](https://osv.dev/vulnerability/BIT-nginx-2026-141138) NGINX ngx_http_mp4_module vulnerability
- **Python**: 2 advisories, worst medium; fixed in 3.16.0, 3.14.11, 3.15.3. Example: [BIT-libpython-2026-147483](https://osv.dev/vulnerability/BIT-libpython-2026-147483) http.client accepts responses with conflicting Content-Lengths, enabling response splitting

### npm

- **axios**: 1 advisory, worst high; fixed in 1.21.0. Example: [GHSA-6746-99mh-37fc](https://osv.dev/vulnerability/GHSA-6746-99mh-37fc) axios: Prototype-polluted unsubscribe causes an uncaught exception in fetch signal cleanup
- **Hono**: 1 advisory, worst low or unrated; fixed in 4.13.26. Example: [GHSA-fchq-xxfc-3c5m](https://osv.dev/vulnerability/GHSA-fchq-xxfc-3c5m) Hono: AWS Lambda adapters put the `Host` header into the request URL without a check, leading to path confusion behind an Application Load Balancer

### Go

- **Docker (moby) (github.com/docker/docker)**: 1 advisory, worst high. Example: [GHSA-7cfq-22r6-qp73](https://osv.dev/vulnerability/GHSA-7cfq-22r6-qp73) Docker Engine insecure-registry fallback via malicious DNS responses

### Hex

- **plug**: 3 advisories, worst high; fixed in 1.20.5, 1.21.0. Example: [EEF-CVE-2026-135639](https://osv.dev/vulnerability/EEF-CVE-2026-135639) Unlimited number of header lines per multipart part in Plug.Parsers.MULTIPART allows memory exhaustion
- **hackney**: 3 advisories, worst high; fixed in 4.14.0. Example: [EEF-CVE-2026-147783](https://osv.dev/vulnerability/EEF-CVE-2026-147783) WebSocket message size limit bypass via empty fragments in hackney

### PyPI

- **pillow**: 1 advisory, worst medium. Example: [GHSA-rr9w-vmjp-9cg9](https://osv.dev/vulnerability/GHSA-rr9w-vmjp-9cg9) Pillow: ImageMath integer division and modulo can trigger a hardware exception

### Maven

No new advisories for the tracked packages.

### NuGet

No new advisories for the tracked packages.

### crates.io

No new advisories for the tracked packages.

### RubyGems

No new advisories for the tracked packages.

## Added to CISA KEV this week (all vendors)

- 2026-12-23: CVE-2026-156442, Quantum CatDV: Quantum CatDV Server Improper Neutralization of Special Elements used in an SQL Command Vulnerability
- 2026-12-23: CVE-2026-156441, Quantum CatDV: Quantum CatDV Server Missing Authentication for Critical Function Vulnerability
- 2026-12-23: CVE-2026-125615, Six Apart Movable Type: Six Apart Movable Type OS Command Injection Vulnerability
- 2026-12-23: CVE-2026-144980, Six Apart Movable Type: Six Apart Movable Type Observable Discrepancy Vulnerability
- 2026-12-22: CVE-2026-138442, ServiceNow ServiceNow AI Platform: ServiceNow AI Platform Unsafe Reflection Vulnerability
- 2026-12-22: CVE-2026-145459, Apple iOS and iPadOS: Apple iOS and iPadOS SQL Injection Vulnerability
- 2026-12-18: CVE-2026-152070, Acronis Acronis Backup: Acronis Backup Improper Authorization Vulnerability
- 2026-12-18: CVE-2026-152079, Acronis Acronis Backup: Acronis Backup OS Command Injection Vulnerability
- 2026-12-18: CVE-2026-146888, Mitel MiCollab: Mitel MiCollab OS Command Injection Vulnerability
- 2026-12-18: CVE-2026-146879, Mitel MiCollab: Mitel MiCollab Use of Hard-coded Credentials Vulnerability
- 2026-12-18: CVE-2026-146868, Mitel MiCollab and MiVoice: Mitel MiCollab and MiVoice Unrestricted Upload of File with Dangerous Type Vulnerability
- 2026-12-18: CVE-2026-146859, Mitel MiCollab: Mitel MiCollab OS Command Injection Vulnerability
- 2026-12-18: CVE-2026-146857, Mitel MiCollab: Mitel MiCollab SQL Injection Vulnerability
- 2026-12-18: CVE-2026-155117, Mitel MiCollab: Mitel MiCollab Untrusted Search Path Vulnerability
- 2026-12-18: CVE-2026-155111, Mitel MiCollab: Mitel MiCollab Initialization of a Resource with an Insecure Default Vulnerability
- 2026-12-18: CVE-2026-155112, Mitel MiCollab: Mitel MiCollab OS Command Injection Vulnerability
- 2026-12-17: CVE-2026-151754, Barracuda Networks Email Security Gateway (ESG): Barracuda Email Security Gateway OS Command Injection Vulnerability
- 2026-12-17: CVE-2026-154269, Drupal Core: Drupal Core Missing Authorization Vulnerability
- 2026-12-17: CVE-2026-133146, Ping Identity PingAM: Ping Identity PingAM Incomplete List of Disallowed Inputs Vulnerability
- 2026-12-16: CVE-2022-32793, Apple Multiple Products: Apple Multiple Products Out-of-Bounds Write Vulnerability
- 2026-12-16: CVE-2022-26771, Apple Multiple Products: Apple Multiple Products Out-of-Bounds Write Vulnerability
- 2026-12-16: CVE-2024-3157, Google Chromium: Google Chromium Out-of-Bounds Write Vulnerability
- 2026-12-16: CVE-2026-120017, SAP NetWeaver AS ABAP and ABAP Platform: SAP NetWeaver AS ABAP and ABAP Platform Improper Verification of Cryptographic Signature Vulnerability
- 2026-12-16: CVE-2025-29927, Vercel Next.js: Vercel Next.js Improper Authorization Vulnerability
- 2026-12-16: CVE-2026-86934, Claris FileMaker Server: Claris FileMaker Server Authorization Bypass Through User-Controlled Key Vulnerability
- 2026-12-16: CVE-2026-58072, Veeam Service Provider Console: Veeam Service Provider Console Path Traversal Vulnerability
- 2026-12-16: CVE-2026-58073, Veeam Service Provider Console: Veeam Service Provider Console Authentication Bypass Using an Alternate Path or Channel Vulnerability
- 2026-12-16: CVE-2026-41225, F5 BIG-IP: F5 BIG-IP Incorrect Use of Privileged APIs Vulnerability
- 2026-12-16: CVE-2025-54249, Adobe Experience Manager: Adobe Experience Manager Server-Side Request Forgery Vulnerability
- 2026-12-16: CVE-2025-4576, Liferay Portal and DXP: Liferay Portal and DXP Cross-Site Scripting Vulnerability
- 2026-12-16: CVE-2025-4123, Grafana Grafana: Grafana Cross-Site Scripting and Open Redirect Vulnerability
- 2026-12-16: CVE-2025-4388, Liferay Portal and DXP: Liferay Portal and DXP Cross-Site Scripting Vulnerability
- 2026-12-16: CVE-2025-46337, ADOdb ADOdb: ADOdb SQL Injection Vulnerability
- 2026-12-16: CVE-2024-38474, Apache HTTP Server: Apache HTTP Server Improper Encoding or Escaping of Output Vulnerability
- 2026-12-16: CVE-2024-25608, Liferay Portal and DXP: Liferay Portal and DXP Open Redirect Vulnerability
- 2026-12-16: CVE-2024-37152, Argo Project Argo CD: Argo Project Argo CD Improper Authentication Vulnerability
- 2026-12-16: CVE-2023-45648, Apache Tomcat: Apache Tomcat Improper Input Validation Vulnerability
- 2026-12-16: CVE-2022-0342, Zyxel Multiple Firewalls: Zyxel Multiple Firewalls Improper Authentication Vulnerability
- 2026-12-16: CVE-2026-142383, Fortinet FortiWeb: Fortinet FortiWeb Path Traversal Vulnerability
- 2026-12-16: CVE-2026-131524, Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software: Cisco Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software Heap-based Buffer Overflow Vulnerability
- 2026-12-16: CVE-2026-145705, Microsoft Windows: Microsoft Windows Out-of-bounds Read Vulnerability

Full data: https://depweather.com/data/latest.json
