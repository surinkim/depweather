# depweather forecast, 2026-12-03

Vulnerabilities published in the last 7 days for 149 popular open-source packages, generated 2026-12-03T19:31:45Z by https://depweather.com from OSV, CISA KEV, FIRST EPSS and NVD data. Severity comes from the upstream advisory.

## Numbers

- Popular packages with a new advisory this week: 16 of 149
- Added to the CISA Known Exploited Vulnerabilities catalog this week (all vendors): 6
- New CVEs in NVD today (UTC): 1158
- CVEs published in 2026-12 so far: 2,549 (same month last year: 5,491)

## By ecosystem

### Packagist

- **Drupal core (drupal/core)**: 1 advisory, worst actively exploited (CISA KEV); fixed in 10.6.23, 11.3.23, 11.4.14. Example: [DRUPAL-CORE-2026-019](https://osv.dev/vulnerability/DRUPAL-CORE-2026-019) Drupal core ships with an `install.php` file for installing Drupal core.
- **Laravel (laravel/framework)**: 18 advisories, worst high; fixed in 12.67.0, 13.26.0, 13.43.0, 12.73.0 and more. Example: [GHSA-8h64-cpq2-9h2g](https://osv.dev/vulnerability/GHSA-8h64-cpq2-9h2g) Laravel: Denial of service via crafted JSON request body
- **Symfony (symfony/http-kernel)**: 13 advisories, worst high; fixed in 5.4.56, 6.4.50, 7.4.23, 8.1.11 and more. Example: [GHSA-5w3m-mfwg-9f8r](https://osv.dev/vulnerability/GHSA-5w3m-mfwg-9f8r) Symfony: X509Authenticator and X509AuthenticationListener Read Escaped RFC 2253 Commas and Bare Slashes Inside a DN Value as RDN Boundaries

### Runtimes & servers

- **PHP**: 17 advisories, worst critical; fixed in 8.2.36, 8.3.37, 8.4.28, 8.5.13. Example: [BIT-libphp-2026-129496](https://osv.dev/vulnerability/BIT-libphp-2026-129496) Timezone cache use-after-free can lead to remote code execution
- **Tomcat**: 16 advisories, worst critical; fixed in 9.0.124, 10.1.62, 11.0.29, 9.0.116 and more. Example: [BIT-tomcat-2026-95517](https://osv.dev/vulnerability/BIT-tomcat-2026-95517) Apache Tomcat: Multiple vulnerabilities in EncryptInterceptor
- **nginx**: 7 advisories, worst critical; fixed in 1.30.7, 1.31.9. Example: [BIT-nginx-2026-123634](https://osv.dev/vulnerability/BIT-nginx-2026-123634) NGINX resolver vulnerability
- **Java (OpenJDK) (java)**: 51 advisories, worst high; fixed in 1.8.0, 8.0.511, 11.0.33, 17.0.21 and more. Example: [BIT-java-2026-91484](https://osv.dev/vulnerability/BIT-java-2026-91484) Vulnerability in Oracle Java SE (component: Java plugin).  Supported versions that are affected are Oracle Java SE: 8u503 and  8u503-perf. Difficult to exploit vulnerability allows low privileged attacker with logon to the infrastructure where Oracle Java SE executes to compromise Oracle Java SE.  W
- **Node.js (node)**: 15 advisories, worst high; fixed in 24.22.3, 26.13.1, 22.23.5. Example: [BIT-node-2026-126051](https://osv.dev/vulnerability/BIT-node-2026-126051) Node.js is vulnerable to a remotely triggerable uncaught exception in TLS servers via deferred handshake callbacks
- **Apache httpd (apache)**: 2 advisories, worst high; fixed in 2.4.71. Example: [BIT-apache-2026-106023](https://osv.dev/vulnerability/BIT-apache-2026-106023) Apache HTTP Server: mod_md NULL pointer dereference leads to child process crash
- **Ruby**: 1 advisory, worst high; fixed in 3.3.14, 3.4.13, 4.0.10. Example: [BIT-ruby-2026-132825](https://osv.dev/vulnerability/BIT-ruby-2026-132825) Ruby before 3.3.14, 3.4.13, and 4.0.10 has a heap-based buffer overflow during case conversion. One byte can be written outside a buffer for, for example, ISO-8859-1 or Windows-1252.
- **Python**: 5 advisories, worst medium; fixed in 3.16.0. Example: [BIT-libpython-2026-124249](https://osv.dev/vulnerability/BIT-libpython-2026-124249) `http.cookiejar` applies expired `Set-Cookie` to cookie store before policy validation

### npm

- **tar**: 20 advisories, worst high; fixed in 8.0.0, 8.0.2, 7.5.24. Example: [GHSA-xm6h-2993-3ch9](https://osv.dev/vulnerability/GHSA-xm6h-2993-3ch9) node-tar PathReservations.getDirs() quadratic memory amplification via unbounded symlink linkpath depth — uncatchable OOM process kill
- **ws**: 1 advisory, worst high; fixed in 5.2.8, 6.2.7, 7.5.14, 8.23.0. Example: [GHSA-37g9-w4hg-h9qr](https://osv.dev/vulnerability/GHSA-37g9-w4hg-h9qr) ws: Memory exhaustion DoS via unbounded automatic pong responses
- **vite**: 1 advisory, worst medium; fixed in 8.4.0-beta.2. Example: [GHSA-qppr-rxr4-jjq2](https://osv.dev/vulnerability/GHSA-qppr-rxr4-jjq2) Vite [beta only]: files otuside `server.fs.allow` and not included in `server.fs.deny` can be served by two requests using `?worker`

### Go

- **Docker (moby) (github.com/docker/docker)**: 1 advisory, worst medium; fixed in 25.0.19-0.20260930191804-250d0dd1b699. Example: [GHSA-6m9p-4h64-m6vh](https://osv.dev/vulnerability/GHSA-6m9p-4h64-m6vh) Moby allows unprivileged local users to inject frames into encrypted Swarm overlay networks

### RubyGems

- **rack**: 2 advisories, worst medium; fixed in 2.2.26, 3.1.24, 3.2.9. Example: [GHSA-frgv-948x-h96g](https://osv.dev/vulnerability/GHSA-frgv-948x-h96g) Rack: `Rack::Multipart::Parser` preserves CRLF from multipart part headers in parsed parameter names (incomplete fix for CVE-2026-26962)

### PyPI

No new advisories for the tracked packages.

### Maven

No new advisories for the tracked packages.

### NuGet

No new advisories for the tracked packages.

### crates.io

No new advisories for the tracked packages.

### Hex

No new advisories for the tracked packages.

## Added to CISA KEV this week (all vendors)

- 2026-12-03: CVE-2026-87887, Acronis Acronis Backup: Acronis Acronis Backup Incorrect Authorization Vulnerability
- 2026-11-30: CVE-2026-125160, TYPO3 TYPO3 CMS: TYPO3 CMS Information Disclosure Vulnerability
- 2026-11-30: CVE-2026-61500, Rejetto HTTP File Server (HFS): Rejetto HTTP File Server (HFS) Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) Vulnerability
- 2026-11-27: CVE-2026-120705, OSGeo GeoServer: OSGeo GeoServer XML Injection Vulnerability
- 2026-11-27: CVE-2026-129243, OSGeo GeoServer: OSGeo GeoServer Incorrect Authorization Vulnerability
- 2026-11-27: CVE-2026-136716, Drupal Core: Drupal Core Improper Check for Unusual or Exceptional Conditions Vulnerability

Full data: https://depweather.com/data/latest.json
