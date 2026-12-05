# depweather forecast, 2026-12-05

Vulnerabilities published in the last 7 days for 149 popular open-source packages, generated 2026-12-05T15:34:39Z by https://depweather.com from OSV, CISA KEV, FIRST EPSS and NVD data. Severity comes from the upstream advisory.

## Numbers

- Popular packages with a new advisory this week: 7 of 149
- Added to the CISA Known Exploited Vulnerabilities catalog this week (all vendors): 6
- New CVEs in NVD today (UTC): 522
- CVEs published in 2026-12 so far: 3,823 (same month last year: 5,491)

## By ecosystem

### npm

- **tar**: 20 advisories, worst high; fixed in 8.0.0, 8.0.2, 7.5.24. Example: [GHSA-xm6h-2993-3ch9](https://osv.dev/vulnerability/GHSA-xm6h-2993-3ch9) node-tar PathReservations.getDirs() quadratic memory amplification via unbounded symlink linkpath depth — uncatchable OOM process kill
- **ws**: 1 advisory, worst high; fixed in 5.2.8, 6.2.7, 7.5.14, 8.23.0. Example: [GHSA-37g9-w4hg-h9qr](https://osv.dev/vulnerability/GHSA-37g9-w4hg-h9qr) ws: Memory exhaustion DoS via unbounded automatic pong responses
- **vite**: 1 advisory, worst medium; fixed in 8.4.0-beta.2. Example: [GHSA-qppr-rxr4-jjq2](https://osv.dev/vulnerability/GHSA-qppr-rxr4-jjq2) Vite [beta only]: files otuside `server.fs.allow` and not included in `server.fs.deny` can be served by two requests using `?worker`

### Packagist

- **Laravel (laravel/framework)**: 22 advisories, worst high; fixed in 12.74.0, 13.44.1, 12.53.0, 13.43.0 and more. Example: [GHSA-c25c-x5r7-2v5m](https://osv.dev/vulnerability/GHSA-c25c-x5r7-2v5m) Laravel: Numeric validation can exhaust resources via extreme exponent input
- **Symfony (symfony/http-kernel)**: 13 advisories, worst high; fixed in 5.4.56, 6.4.50, 7.4.23, 8.1.11 and more. Example: [GHSA-5w3m-mfwg-9f8r](https://osv.dev/vulnerability/GHSA-5w3m-mfwg-9f8r) Symfony: X509Authenticator and X509AuthenticationListener Read Escaped RFC 2253 Commas and Bare Slashes Inside a DN Value as RDN Boundaries

### RubyGems

- **rack**: 5 advisories, worst high; fixed in 3.1.24, 3.2.9, 2.2.26. Example: [GHSA-58mf-c3jj-277p](https://osv.dev/vulnerability/GHSA-58mf-c3jj-277p) Rack: Multipart parser searches the load path for every unknown part `charset`, allowing denial of service via CPU exhaustion

### Go

- **Docker (moby) (github.com/docker/docker)**: 1 advisory, worst medium; fixed in 25.0.19-0.20260930191804-250d0dd1b699. Example: [GHSA-6m9p-4h64-m6vh](https://osv.dev/vulnerability/GHSA-6m9p-4h64-m6vh) Moby allows unprivileged local users to inject frames into encrypted Swarm overlay networks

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

### Runtimes & servers

No new advisories for the tracked packages.

## Added to CISA KEV this week (all vendors)

- 2026-12-04: CVE-2026-139934, Microsoft Azure API Management (APIM): Microsoft Azure API Management Incorrect Authorization Vulnerability
- 2026-12-04: CVE-2026-80325, Ping Identity PingIDM: Ping Identity PingIDM Incorrect Permission Assignment for Critical Resource Vulnerability
- 2026-12-04: CVE-2026-80326, Ping Identity PingIDM: Ping Identity PingIDM Improper Preservation of Permissions Vulnerability
- 2026-12-03: CVE-2026-87887, Acronis Acronis Backup: Acronis Acronis Backup Incorrect Authorization Vulnerability
- 2026-11-30: CVE-2026-125160, TYPO3 TYPO3 CMS: TYPO3 CMS Information Disclosure Vulnerability
- 2026-11-30: CVE-2026-61500, Rejetto HTTP File Server (HFS): Rejetto HTTP File Server (HFS) Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG) Vulnerability

Full data: https://depweather.com/data/latest.json
