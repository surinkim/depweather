# depweather forecast, 2026-12-10

Vulnerabilities published in the last 7 days for 149 popular open-source packages, generated 2026-12-10T22:35:41Z by https://depweather.com from OSV, CISA KEV, FIRST EPSS and NVD data. Severity comes from the upstream advisory.

## Numbers

- Popular packages with a new advisory this week: 13 of 149
- Added to the CISA Known Exploited Vulnerabilities catalog this week (all vendors): 15
- New CVEs in NVD today (UTC): 838
- CVEs published in 2026-12 so far: 9,529 (same month last year: 5,491)

## By ecosystem

### npm

- **tar**: 3 advisories, worst high; fixed in 8.0.0. Example: [GHSA-5qxq-cgm8-6j7r](https://osv.dev/vulnerability/GHSA-5qxq-cgm8-6j7r) node-tar async extract: deep symlink linkpath reaches quadratic getDirs, causing uncatchable heap-exhaustion DoS

### NuGet

- **ASP.NET Core (Microsoft.AspNetCore.App.Runtime.linux-x64)**: 11 advisories, worst high; fixed in 10.0.16, 11.0.1, 2.3.15. Example: [GHSA-c35g-x539-955v](https://osv.dev/vulnerability/GHSA-c35g-x539-955v) Microsoft Security Advisory CVE-2026-133298 - ASP.NET Core Denial of Service Vulnerability
- **.NET runtime (Microsoft.NETCore.App.Runtime.linux-x64)**: 3 advisories, worst high; fixed in 10.0.16, 11.0.1. Example: [GHSA-v6gj-8rrw-2vg5](https://osv.dev/vulnerability/GHSA-v6gj-8rrw-2vg5) Microsoft Security Advisory CVE-2026-133285 - .NET Denial of Service Vulnerability
- **System.Text.Json**: 1 advisory, worst high; fixed in 10.0.16, 11.0.1. Example: [GHSA-jhxf-6qff-p2jg](https://osv.dev/vulnerability/GHSA-jhxf-6qff-p2jg) Microsoft Security Advisory CVE-2026-128145 - .NET Denial of Service Vulnerability

### Packagist

- **Laravel (laravel/framework)**: 3 advisories, worst high; fixed in 12.74.0, 13.44.1, 12.53.0, 13.43.0 and more. Example: [GHSA-c25c-x5r7-2v5m](https://osv.dev/vulnerability/GHSA-c25c-x5r7-2v5m) Laravel: Numeric validation can exhaust resources via extreme exponent input
- **Carbon (nesbot/carbon)**: 2 advisories, worst medium; fixed in 3.15.2. Example: [GHSA-2v85-79j8-g549](https://osv.dev/vulnerability/GHSA-2v85-79j8-g549) Carbon: isoFormat() and translatedFormat() take quadratic time in the length of the format string

### RubyGems

- **rack**: 3 advisories, worst high; fixed in 3.1.24, 3.2.9, 2.2.26. Example: [GHSA-58mf-c3jj-277p](https://osv.dev/vulnerability/GHSA-58mf-c3jj-277p) Rack: Multipart parser searches the load path for every unknown part `charset`, allowing denial of service via CPU exhaustion

### Hex

- **Phoenix**: 1 advisory, worst high; fixed in 1.5.17, 1.6.19, 1.7.26, 1.8.18. Example: [EEF-CVE-2026-121807](https://osv.dev/vulnerability/EEF-CVE-2026-121807) Excessive memory use when decoding socket messages
- **LiveView (phoenix_live_view)**: 1 advisory, worst medium; fixed in 1.0.21, 1.1.35, 1.2.16. Example: [EEF-CVE-2026-144442](https://osv.dev/vulnerability/EEF-CVE-2026-144442) Cross-site scripting in Phoenix.Component.dynamic_tag/1 via attribute injection in the tag name

### Runtimes & servers

- **MongoDB**: 1 advisory, worst high; fixed in 8.0.34, 8.3.13, 9.0.4. Example: [BIT-mongodb-2026-104004](https://osv.dev/vulnerability/BIT-mongodb-2026-104004) Collection validators using collation-accepting expressions can crash MongoDB Server on insert
- **Python**: 1 advisory, worst medium; fixed in 3.16.0. Example: [BIT-libpython-2026-107784](https://osv.dev/vulnerability/BIT-libpython-2026-107784) tarfile extraction filters accept drive-relative paths on Windows
- **nginx**: 1 advisory, worst medium; fixed in 1.24.0, 1.30.8, 1.31.10. Example: [BIT-nginx-2026-132779](https://osv.dev/vulnerability/BIT-nginx-2026-132779) NGINX ngx_http_write_filter_module module vulnerability

### crates.io

- **serde_json**: 3 advisories, worst low or unrated; fixed in 1.0.156, 1.0.157. Example: [RUSTSEC-2026-0659](https://osv.dev/vulnerability/RUSTSEC-2026-0659) Deserialization of `bool` in a map key can produce non-UTF-8 error message

### PyPI

No new advisories for the tracked packages.

### Maven

No new advisories for the tracked packages.

### Go

No new advisories for the tracked packages.

## Added to CISA KEV this week (all vendors)

- 2026-12-10: CVE-2026-136858, JetBrains TeamCity: JetBrains TeamCity Authorization Bypass Through User-Controlled Key Vulnerability
- 2026-12-10: CVE-2026-147577, Fortinet FortiAnalyzer and FortiManager: Fortinet FortiAnalyzer and FortiManager Improper Authentication Vulnerability
- 2026-12-10: CVE-2026-0342, Palo Alto Networks PAN-OS: Palo Alto PAN-OS Improper Verification of Cryptographic Signature Vulnerability
- 2026-12-10: CVE-2026-105519, Microsoft Windows: Microsoft Windows Improper Resolution of Path Equivalence Vulnerability
- 2026-12-09: CVE-2026-23871, Meta Platforms WhatsApp: Meta Platforms WhatsApp Improper Input Validation Vulnerability
- 2026-12-09: CVE-2026-52910, Linux Kernel: Linux Kernel BPF Reuseport Race Condition Vulnerability
- 2026-12-09: CVE-2026-142748, Microsoft .NET Framework: Microsoft .NET Framework Code Injection Vulnerability
- 2026-12-09: CVE-2026-145717, F5 BIG-IP APM: F5 BIG-IP APM Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection') Vulnerability
- 2026-12-09: CVE-2026-144435, F5 AI Guardrails and Red Team: F5 AI Guardrails and Red Team Server-Side Request Forgery Vulnerability
- 2026-12-09: CVE-2026-131530, Cisco Secure Email Gateway: Cisco Secure Email Gateway Improper Neutralization of Directives in Dynamically Evaluated Code Vulnerability
- 2026-12-07: CVE-2026-145693, Microsoft Exchange Server: Microsoft Exchange Server Improper Neutralization of Input During Web Page Generation (Cross-site Scripting) Vulnerability
- 2026-12-04: CVE-2026-139934, Microsoft Azure API Management (APIM): Microsoft Azure API Management Incorrect Authorization Vulnerability
- 2026-12-04: CVE-2026-80325, Ping Identity PingIDM: Ping Identity PingIDM Incorrect Permission Assignment for Critical Resource Vulnerability
- 2026-12-04: CVE-2026-80326, Ping Identity PingIDM: Ping Identity PingIDM Improper Preservation of Permissions Vulnerability
- 2026-12-03: CVE-2026-87887, Acronis Acronis Backup: Acronis Acronis Backup Incorrect Authorization Vulnerability

Full data: https://depweather.com/data/latest.json
