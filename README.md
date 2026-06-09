# 🔒 Security Header Analyzer 

![Python](https://img.shields.io/badge/Python-3.8+-blue?logo=python)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-green)
![Async](https://img.shields.io/badge/Async-asyncio%20%2B%20aiohttp-purple)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Purpose](https://img.shields.io/badge/Purpose-Authorized%20Security%20Auditing%20Only-red)

**Created by Soumit Santra — Security Header Analyzer: Professional Web Security Auditing**
© 2026 Soumit Santra. All rights reserved.

---

## ⚠️ LEGAL & ETHICAL NOTICE

> **THIS TOOL IS STRICTLY FOR AUTHORIZED SECURITY AUDITING ONLY!**
>
> - **DO NOT USE** on websites or web applications you do not own or operate without explicit written permission
> - **UNAUTHORIZED SCANNING** may violate the Computer Fraud and Abuse Act (USA), Computer Misuse Act (UK), and similar laws worldwide
> - **OBTAIN WRITTEN AUTHORIZATION** before scanning any third-party systems
> - **THE AUTHOR IS NOT RESPONSIBLE** for misuse, damages, or any legal consequences arising from unauthorized use

**Ethical Use Only:**
- Security auditing of your own web infrastructure
- Authorized penetration testing with proper engagement contracts
- Bug bounty programs with explicit web security scope
- Educational learning in controlled lab environments
- Corporate security team assessments with management approval
- **Never use against targets without explicit written permission**

---

## 📚 What Is This?

Security Header Analyzer is a comprehensive, async-powered web security auditing tool designed for security engineers, penetration testers, and DevSecOps teams. It performs deep inspection of HTTP security posture including response headers, TLS/SSL configuration, CORS policies, cookie hygiene, DNS security records, WAF detection, secret scanning, GraphQL endpoint security, and much more — all in a single scan.

---

## ✨ Features

### 🛡️ Security Header Analysis

- **10 Critical Headers Checked** — Content-Security-Policy, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy, CORP, COOP, COEP, X-XSS-Protection
- **Deep CSP Parsing** — Validates nonce strength (≥128 bits), hash format integrity (SHA-256/384/512), unsafe-inline/eval detection, wildcard source detection, and missing critical directives
- **HSTS Validation** — Checks max-age sufficiency (≥31536000), includeSubDomains, and preload presence
- **Referrer & Permissions Policy Analysis** — Flags weak referrer policies; checks camera, microphone, and geolocation restrictions

### 🔒 TLS / SSL Inspection

- **Certificate Validation** — Expiry status, days remaining, self-signed detection, SAN extraction
- **Cipher Suite Analysis** — Flags RC4, DES, 3DES, NULL, EXPORT, ANON, MD5 components
- **TLS Version Enforcement** — Warns on TLSv1/1.1 (BEAST/POODLE risk), recommends TLS 1.3
- **Perfect Forward Secrecy** — Detects RSA key exchange (no PFS) vs. ECDHE/DHE (PFS-enabled)
- **Key Bit Strength** — Flags cipher keys under 128 bits

### 🌐 WAF Detection 

- **13 WAF Signatures** — Cloudflare, Sucuri, Imperva/Incapsula, Akamai, AWS WAF, Wordfence, ModSecurity, F5 BIG-IP, Barracuda, FortiGate, Nginx+NAXSI, CloudFront, and more
- **Multi-Signal Detection** — Cross-references response headers, cookie patterns, and HTML body patterns
- **Confidence Ratings** — HIGH / MEDIUM confidence per WAF match
- **No-WAF Alert** — Flags sites with no detectable WAF as a LOW severity finding

### 🔍 DNS Security 

- **SPF Record Validation** — Detects missing SPF, weak `+all`/`?all` policies vs. strict `-all`/`~all`
- **DMARC Policy Enforcement** — Checks for missing DMARC and flags `p=none` (monitor-only, no enforcement)
- **CAA Record Detection** — Identifies whether CAs are restricted from issuing certificates
- **DNSSEC Verification** — Checks for the AD flag via UDP query to confirm DNSSEC validation
- **Requires `dnspython`** — Gracefully degrades with an informational notice if not installed

### 🔑 Secret Scanning 

- **30+ Secret Patterns** — AWS Access Keys/Secret Keys, GitHub tokens (PAT/OAuth/App), Google API Keys, Slack tokens/webhooks, Stripe keys, Twilio, SendGrid, Mailchimp, JWT tokens, PEM private keys, database connection strings, Firebase configs, Azure storage keys, Heroku API keys, NPM auth tokens, SSH private keys, generic passwords/API keys/bearer tokens
- **False-Positive Filtering** — Suppresses placeholder values like `your_api_key`, `changeme`, `example`, `xxxxxxxxx`
- **Value Masking** — Reports only the first 6 + last 3 characters of any matched secret for safe reporting
- **Deduplication** — SHA-256 hashes of secret values prevent duplicate findings
- **Context Extraction** — Provides 150-character surrounding context for each finding

### ⚡ GraphQL Security 

- **Endpoint Discovery** — Probes 9 common GraphQL paths (`/graphql`, `/api/graphql`, `/gql`, etc.)
- **Introspection Detection** — Identifies schemas exposed to unauthenticated queries
- **Query Batching Test** — Detects batch query support (amplification/brute-force risk)
- **Depth Limit Testing** — Sends 10-level nested queries to check for DoS protections
- **Alias-Based Complexity** — Tests 100-alias queries for complexity limiting enforcement
- **Playground Exposure** — Detects GraphiQL, GraphQL Playground, and Altair IDE exposure

### 🔗 CORS Analysis

- **Wildcard Origin Detection** — Flags `*` with `credentials=true` (critical) and `*` without credentials (medium)
- **Null Origin Detection** — Identifies dangerous `null` CORS origin allowance
- **Dangerous Methods** — Flags DELETE, PUT, PATCH in Access-Control-Allow-Methods
- **Authorization Header Exposure** — Warns when Authorization is allowed in cross-origin requests
- **Vary Header Validation** — Checks for missing `Vary: Origin` in credentialed CORS configurations

### 🍪 Cookie Security

- **Per-Cookie Inspection** — Secure, HttpOnly, SameSite attribute validation
- **SameSite=None Guard** — Flags SameSite=None without the Secure flag
- **Framework Cookie Detection** — Recognizes `laravel_session`, `csrftoken`, `ci_session`, `wordpress_logged_in`

### 📦 JS Library Fingerprinting & CVE Matching

- **12 Libraries Detected** — jQuery, Bootstrap, Angular, Lodash, Moment.js, Handlebars, Underscore, React, Vue, D3, Axios, Three.js
- **Built-in CVE Database** — Maps detected library versions against known CVEs with severity ratings (CRITICAL/HIGH/MEDIUM)
- **Notable CVEs Covered** — CVE-2020-11022 (jQuery XSS), CVE-2019-10744 (Lodash prototype pollution), CVE-2021-23369 (Handlebars RCE), CVE-2022-24785 (Moment.js path traversal), and more

### 🔎 Subresource Integrity (SRI)

- **External Script Detection** — Identifies all third-party `<script src>` tags
- **SRI Coverage Percentage** — Reports what fraction of external scripts carry integrity hashes
- **Per-Script Findings** — Flags each external script missing an `integrity` attribute

### 📂 Dependency Scanning

- **9 Manifest Paths Checked** — `package.json`, `composer.json`, `requirements.txt`, `Gemfile`, `.npmrc`, `yarn.lock`, `Pipfile`, `composer.lock`, `bower.json`
- **False-Positive Suppression** — Skips redirects to homepage, HTML responses, and mismatched MIME types using content signatures
- **`.npmrc` Critical Alert** — Escalates severity to CRITICAL for exposed npm auth tokens

### 🖥️ Server Fingerprinting

- **Web Server Detection** — 40+ server signatures including Nginx, Apache, LiteSpeed, Caddy, IIS, Gunicorn, Kestrel, Varnish, and CDN/WAF edges
- **Framework Detection** — Laravel, WordPress, Django, Next.js, Nuxt.js, React, Vue, Angular, Shopify, Magento, CodeIgniter, Drupal, Joomla
- **Language Detection** — PHP, ASP.NET, Node.js/Express, Python/Django, Ruby/Rails
- **CDN Detection** — Cloudflare, Fastly, Akamai, Azure, Google Cloud, Hostinger CDN

### 🌍 HTTP/2 & Protocol Detection

- **HTTP/2 Detection** — Uses `httpx` with `http2=True` for accurate protocol negotiation
- **HTTP/3 Hint** — Parses `Alt-Svc` header for `h3` or `quic` signals
- **HTTP/1.1 Fallback Warning** — Flags sites not supporting HTTP/2

### 📋 Security.txt

- **RFC 9116 Compliance** — Checks `.well-known/security.txt` and `/security.txt`
- **Field Validation** — Verifies presence of Contact, Expires, and Encryption fields
- **Expiry Detection** — Flags expired security.txt files

### 🤖 robots.txt Analysis

- **Sensitive Path Detection** — Identifies disclosed `/api`, `/backup`, `/.git`, `/.env`, `/config`, `/staging`, and similar paths
- **CMS Admin Path Tagging** — Marks common CMS paths (`/wp-admin`, `/administrator`) as informational rather than alarming

### 📊 Scoring & Grading

- **0–100 Score** — Weighted deductions: CRITICAL (−25, cap 50), HIGH (−10, cap 35), MEDIUM (−4, cap 20), LOW (−1, cap 5)
- **Letter Grades** — A+ (90+), A (80+), B (60+), C (40+), F (<40)
- **Highest CVSS Estimate** — Maps CRITICAL→10.0, HIGH→8.0, MEDIUM→5.5, LOW→3.0

### ⚙️ Async Architecture 

- **`asyncio.gather` Optimization** — All independent checks (HTTP/2, security.txt, robots.txt, SRI, dependency scanning, GraphQL) run concurrently per target
- **Semaphore-Controlled Concurrency** — Configurable thread count (default: 10) prevents overloading targets
- **`aiohttp` Session Reuse** — Single connector with DNS cache (TTL 300s) and per-host limits

---

## 🛠️ Requirements

- Python **3.8+**
- No elevated privileges required (pure HTTP/socket-based)

**Install dependencies:**
```bash
pip install -r requirements.txt
```

**`requirements.txt`:**
```
aiohttp
httpx
rich
reportlab
beautifulsoup4
lxml
```

**Optional (enhanced capabilities):**
- `dnspython` — DNS Security checks (SPF, DMARC, CAA, DNSSEC)

```bash
pip install dnspython
```

---

## 💻 Installation

### Option 1: Clone from GitHub (Recommended)

```bash
git clone https://github.com/Soumit-Santra/SecurityHeaderAnalyzer.git
cd SecurityHeaderAnalyzer

# Create virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate       # Linux/macOS
venv\Scripts\activate          # Windows

# Install dependencies
pip install -r requirements.txt
```

### Option 2: Direct Download

1. Download the repository as a ZIP from GitHub
2. Extract and navigate into the folder
3. Run `pip install -r requirements.txt`
4. Launch with `python analyzer.py`

---

## 🚦 Usage

### Interactive Mode (Default)

```bash
python analyzer.py
```

You'll be prompted to enter one or more comma-separated URLs:

```
Security Header Analyzer
Enter target URL(s), comma-separated. Example: google.com, github.com

> example.com, mysite.org
```

### Command-Line Mode

```bash
python analyzer.py https://example.com
```

### Scan Multiple URLs from a File

```bash
python analyzer.py --file urls.txt
```

### Auto-Save Report

```bash
python analyzer.py https://example.com --report html
python analyzer.py https://example.com --report json
python analyzer.py https://example.com --report pdf
```

### All Options

```
usage: analyzer.py [-h] [--file FILE] [--threads THREADS] [--report {html,json,pdf}] [url]

positional arguments:
  url                   Target URL to scan

options:
  -h, --help            Show this help message and exit
  --file FILE           File containing URLs (one per line)
  --threads THREADS     Concurrent scan threads (default: 10)
  --report {html,json,pdf}
                        Auto-save report in this format
```

---

## 📊 Output & Reports

### Terminal Output

The terminal output renders rich, color-coded sections for every check including:

- Grade badge and score summary
- WAF detection result with evidence
- DNS security table (SPF / DMARC / CAA / DNSSEC)
- Secret scanning results (masked values, context)
- GraphQL endpoint findings
- HTTP metadata and protocol info
- TLS certificate details
- CORS configuration and issues
- Security.txt and robots.txt status
- SRI coverage percentage
- JS library fingerprinting with CVE listings
- Dependency manifest exposure
- Cookie attribute table
- Server fingerprint
- Full security header table with status, impact, and fixes
- Consolidated recommendations sorted by severity

### Report Formats

| Format | Best For |
|--------|----------|
| HTML | Styled forensic dashboard, stakeholder reports, CI/CD artifacts |
| JSON | SIEM ingestion, automated pipelines, further processing with `jq` |
| PDF | Professional audit reports (requires `reportlab`) |

Reports are saved under:
```
reports/scan_YYYY-MM-DD_HH-MM-SS/report.{html,json,pdf}
```

---

## 📁 Project Structure

```
SecurityHeaderAnalyzer/
├── analyzer.py           # Main entry point — scanner, CLI, async orchestration
├── requirements.txt      # Python dependencies
├── .gitignore            # Git exclusions
├── README.md             # This file
└── reports/              # Auto-generated scan reports (gitignored)
```

---

## 🧩 Module Overview

| Component | Responsibility |
|-----------|---------------|
| `detect_waf()` | WAF fingerprinting via headers, cookies, and body patterns |
| `check_dns_security()` | SPF / DMARC / CAA / DNSSEC resolution via dnspython |
| `scan_secrets()` | 30+ regex patterns for leaked credentials and tokens |
| `check_graphql()` | GraphQL endpoint discovery and security probe suite |
| `analyze_tls()` | SSL/TLS certificate and cipher suite inspection |
| `analyze_http2()` | HTTP/2 and HTTP/3 hint detection via httpx |
| `analyze_csp()` | Content-Security-Policy deep parsing and validation |
| `analyze_cors()` | CORS misconfiguration detection |
| `fingerprint_js_libraries()` | JS library version extraction and CVE matching |
| `scan_dependencies()` | Exposed manifest file detection with false-positive suppression |
| `check_sri()` | Subresource Integrity coverage analysis |
| `analyze_cookies()` | Cookie security attribute validation |
| `check_security_txt()` | RFC 9116 security.txt compliance check |
| `analyze_robots_txt()` | Sensitive path disclosure detection |
| `scan_target()` | Main async orchestrator — runs all checks concurrently |
| `generate_html_report()` | Full HTML forensic dashboard generation |
| `generate_json_report()` | Machine-readable JSON export |
| `generate_pdf_report()` | ReportLab PDF report generation |

---

## 📈 Scoring Reference

| Severity | Score Penalty | Grade Impact |
|----------|--------------|-------------|
| CRITICAL | −25 per finding (max −50) | Major grade drop |
| HIGH | −10 per finding (max −35) | Significant drop |
| MEDIUM | −4 per finding (max −20) | Moderate drop |
| LOW | −1 per finding (max −5) | Minor drop |

| Score Range | Grade |
|-------------|-------|
| 90–100 | A+ |
| 80–89 | A |
| 60–79 | B |
| 40–59 | C |
| 0–39 | F |

---

## 🔐 Secret Patterns Detected

| Category | Patterns |
|----------|----------|
| AWS | Access Key ID, Secret Access Key |
| GitHub | PAT (`ghp_`), OAuth (`gho_`), App tokens (`ghs_`/`ghu_`) |
| Google | API Key (`AIza...`), OAuth Client ID |
| Slack | Bot/App/User tokens (`xox*`), Incoming Webhooks |
| Stripe | Secret keys (`sk_live/test_`), Publishable keys (`pk_live/test_`) |
| Payment | Square Access Token, PayPal/Braintree Token |
| APIs | Twilio, SendGrid, Mailchimp, Heroku, NPM auth |
| Cloud | Azure Storage Connection String |
| Auth | JWT Tokens, Bearer tokens, Generic API keys |
| Crypto | RSA/EC/DSA/ECDSA PEM Private Keys, SSH Private Keys |
| Database | MongoDB, MySQL, PostgreSQL, Redis, MSSQL connection strings |
| Firebase | Firebase Config with embedded API key |
| Generic | Hardcoded passwords in source (`password=`, `passwd=`) |

---

## ⚖️ Legal Considerations

### Allowed Uses
- ✅ Security auditing of websites and APIs you own or operate
- ✅ Authorized penetration testing with written engagement contracts
- ✅ Bug bounty programs with explicit web application scope
- ✅ Educational use in controlled lab environments
- ✅ DevSecOps pipeline integration for your own deployments
- ✅ Corporate security assessments with management approval

### Prohibited Uses
- ❌ Scanning websites or APIs without explicit written permission
- ❌ Exploiting discovered vulnerabilities without authorization
- ❌ Circumventing security measures
- ❌ Any malicious, harmful, or unauthorized activity

### Applicable Laws

Be aware of these frameworks in your jurisdiction:
- Computer Fraud and Abuse Act (CFAA) — USA
- Computer Misuse Act (CMA) — UK
- Information Technology Act — India
- Cybercrime Act — Various countries
- GDPR and data protection regulations — EU

---

## 🤝 Contributing

Contributions are welcome for:

- Additional WAF signatures and detection heuristics
- New secret scanning patterns for emerging services
- JS library CVE database updates
- GraphQL and API security checks
- Improved false-positive filtering
- New report formats (Markdown, SARIF, CSV)
- Bug fixes and stability improvements
- macOS-specific testing and fixes

**Guidelines:**
- Follow PEP 8 style conventions
- Add docstrings to new functions and modules
- Maintain the ethical-use focus throughout
- Update this README for new feature additions

---

## 📚 Further Reading

- OWASP Secure Headers Project — [owasp.org/www-project-secure-headers](https://owasp.org/www-project-secure-headers/)
- Mozilla Observatory — [observatory.mozilla.org](https://observatory.mozilla.org)
- Content Security Policy Reference — [content-security-policy.com](https://content-security-policy.com)
- HSTS Preload List — [hstspreload.org](https://hstspreload.org)
- RFC 9116 — security.txt — [rfc-editor.org/rfc/rfc9116](https://www.rfc-editor.org/rfc/rfc9116)
- OWASP Top 10 — [owasp.org/Top10](https://owasp.org/Top10)
- MITRE ATT&CK — [attack.mitre.org](https://attack.mitre.org)
- NIST Cybersecurity Framework — [nist.gov/cyberframework](https://www.nist.gov/cyberframework)
- CWE List — [cwe.mitre.org](https://cwe.mitre.org)

---

## ⚠️ Final Warning

**This tool performs active HTTP requests, TLS handshakes, DNS resolution, and endpoint probing against target hosts. It may:**

- Generate detectable traffic that is logged by target systems
- Trigger WAF or IDS/IPS alerts on hardened targets
- Be subject to rate limiting or IP blocking by scanned services
- Violate terms of service of scanned platforms if used without authorization

**Remember:**
- Authorization is MANDATORY
- Documentation of scope is ESSENTIAL
- Ethical conduct is NON-NEGOTIABLE
- Legal compliance is YOUR RESPONSIBILITY

**When in doubt, DON'T SCAN. Always obtain explicit written permission first.**

---

## 📄 License

MIT License — See [LICENSE](LICENSE) file for details.

This tool is provided "as is" without warranty of any kind. The author accepts no liability for misuse or damages. Users are solely responsible for ensuring their use complies with all applicable laws and regulations.

---

*"Security is not a product, but a process — and a process starts with knowing what you're exposing."*

