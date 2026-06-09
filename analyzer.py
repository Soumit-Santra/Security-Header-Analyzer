# ============================================================
# Security Header Analyzer 
# ============================================================
# Author:   Soumit Santra
# GitHub:   https://github.com/Soumit-Santra
# Purpose:  Professional Web Security Auditing Tool
# License:  MIT
# Version:  12.0
# © 2026 Soumit Santra. All rights reserved.
#
# LEGAL NOTICE:
# This tool is strictly for authorized security auditing only.
# Do not use against systems you do not own or have explicit
# written permission to test. Unauthorized use is illegal.
# ============================================================

import asyncio
import aiohttp
import httpx
import argparse
import os
import sys
import re
import json
import hashlib
import base64
import socket
import ssl
from html import escape
from datetime import datetime
from urllib.parse import urlparse, urljoin
from http.cookies import SimpleCookie
from bs4 import BeautifulSoup

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

# Windows compatibility for aiohttp
if sys.platform.startswith("win"):
    asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

console = Console()

# ============================================================
# HEADER DEFINITIONS
# ============================================================
HEADERS = {
    "Content-Security-Policy": {
        "desc": "Controls which resources the browser may load.",
        "impact": "Weak CSP increases XSS and injection risk."
    },
    "Strict-Transport-Security": {
        "desc": "Forces browsers to use HTTPS.",
        "impact": "Missing or weak HSTS allows downgrade attacks."
    },
    "X-Content-Type-Options": {
        "desc": "Prevents MIME sniffing.",
        "impact": "Browsers may interpret files as executable content."
    },
    "X-Frame-Options": {
        "desc": "Protects against clickjacking.",
        "impact": "Site can be embedded in malicious iframes."
    },
    "X-XSS-Protection": {
        "desc": "Legacy browser XSS filter.",
        "impact": "Mostly ignored by modern browsers."
    },
    "Referrer-Policy": {
        "desc": "Controls referrer information sent to other sites.",
        "impact": "Sensitive URLs may leak to third parties."
    },
    "Permissions-Policy": {
        "desc": "Restricts browser features.",
        "impact": "Camera, microphone, or geolocation may be accessible."
    },
    "Cross-Origin-Resource-Policy": {
        "desc": "Controls which origins can read the response.",
        "impact": "Missing CORP allows cross-origin data leakage."
    },
    "Cross-Origin-Opener-Policy": {
        "desc": "Isolates browsing context from cross-origin windows.",
        "impact": "Missing COOP allows cross-origin attacks via window references."
    },
    "Cross-Origin-Embedder-Policy": {
        "desc": "Prevents loading cross-origin resources without CORS.",
        "impact": "Missing COEP disables powerful features like SharedArrayBuffer."
    }
}

SEVERITY_PENALTY = {
    "CRITICAL": 25,
    "HIGH": 10,
    "MEDIUM": 4,
    "LOW": 1
}

# ============================================================
# KNOWN VULNERABLE JS LIBRARY VERSIONS
# ============================================================
JS_VULNERABILITY_DB = {
    "jquery": [
        {"max_version": "1.6.4", "cve": "CVE-2011-4969", "severity": "MEDIUM", "desc": "XSS via location.hash"},
        {"max_version": "1.12.3", "cve": "CVE-2015-9251", "severity": "MEDIUM", "desc": "XSS via cross-domain Ajax"},
        {"max_version": "2.2.4", "cve": "CVE-2015-9251", "severity": "MEDIUM", "desc": "XSS via cross-domain Ajax"},
        {"max_version": "3.4.0", "cve": "CVE-2019-11358", "severity": "MEDIUM", "desc": "Prototype pollution"},
        {"max_version": "3.5.0", "cve": "CVE-2020-11022", "severity": "MEDIUM", "desc": "XSS in jQuery.htmlPrefilter"},
        {"max_version": "3.5.0", "cve": "CVE-2020-11023", "severity": "MEDIUM", "desc": "XSS via <option> elements"},
    ],
    "bootstrap": [
        {"max_version": "3.4.0", "cve": "CVE-2019-8331", "severity": "MEDIUM", "desc": "XSS in tooltip/popover"},
        {"max_version": "4.3.0", "cve": "CVE-2019-8331", "severity": "MEDIUM", "desc": "XSS in tooltip/popover"},
        {"max_version": "3.3.6", "cve": "CVE-2016-10735", "severity": "MEDIUM", "desc": "XSS in data-target"},
    ],
    "angular": [
        {"max_version": "1.6.8", "cve": "CVE-2019-14863", "severity": "MEDIUM", "desc": "Prototype pollution"},
        {"max_version": "1.7.9", "cve": "CVE-2020-7676", "severity": "MEDIUM", "desc": "XSS via JQLite"},
    ],
    "lodash": [
        {"max_version": "4.17.11", "cve": "CVE-2019-10744", "severity": "CRITICAL", "desc": "Prototype pollution"},
        {"max_version": "4.17.15", "cve": "CVE-2020-8203", "severity": "HIGH", "desc": "Prototype pollution via zipObjectDeep"},
        {"max_version": "4.17.20", "cve": "CVE-2021-23337", "severity": "HIGH", "desc": "Command injection via template"},
    ],
    "moment": [
        {"max_version": "2.19.2", "cve": "CVE-2017-18214", "severity": "HIGH", "desc": "ReDoS via long date strings"},
        {"max_version": "2.29.1", "cve": "CVE-2022-24785", "severity": "HIGH", "desc": "Path traversal"},
    ],
    "handlebars": [
        {"max_version": "4.5.2", "cve": "CVE-2019-19919", "severity": "CRITICAL", "desc": "Prototype pollution"},
        {"max_version": "4.7.6", "cve": "CVE-2021-23369", "severity": "CRITICAL", "desc": "RCE via template injection"},
    ],
    "underscore": [
        {"max_version": "1.12.0", "cve": "CVE-2021-23358", "severity": "HIGH", "desc": "RCE via template injection"},
    ],
    "react": [
        {"max_version": "16.0.0", "cve": "CVE-2018-6341", "severity": "MEDIUM", "desc": "XSS via SSR"},
    ],
    "vue": [
        {"max_version": "2.5.21", "cve": "CVE-2019-7609", "severity": "CRITICAL", "desc": "Prototype pollution"},
    ],
}

JS_LIBRARY_PATTERNS = [
    {"name": "jquery",      "pattern": r'jquery[.-](\d+\.\d+\.?\d*)(?:\.min)?\.js',      "alt": r'jQuery v(\d+\.\d+\.?\d*)'},
    {"name": "bootstrap",   "pattern": r'bootstrap[.-](\d+\.\d+\.?\d*)(?:\.min)?\.js'},
    {"name": "angular",     "pattern": r'angular[.-](\d+\.\d+\.?\d*)(?:\.min)?\.js'},
    {"name": "lodash",      "pattern": r'lodash[.-](\d+\.\d+\.?\d*)(?:\.min)?\.js'},
    {"name": "moment",      "pattern": r'moment[.-](\d+\.\d+\.?\d*)(?:\.min)?\.js'},
    {"name": "handlebars",  "pattern": r'handlebars[.-](\d+\.\d+\.?\d*)(?:\.min)?\.js'},
    {"name": "underscore",  "pattern": r'underscore[.-](\d+\.\d+\.?\d*)(?:\.min)?\.js'},
    {"name": "react",       "pattern": r'react[.-](\d+\.\d+\.?\d*)(?:\.min)?\.js'},
    {"name": "vue",         "pattern": r'vue[.-](\d+\.\d+\.?\d*)(?:\.min)?\.js'},
    {"name": "d3",          "pattern": r'd3[.-](\d+\.\d+\.?\d*)(?:\.min)?\.js'},
    {"name": "axios",       "pattern": r'axios[.-](\d+\.\d+\.?\d*)(?:\.min)?\.js'},
    {"name": "three",       "pattern": r'three[.-](\d+\.\d+\.?\d*)(?:\.min)?\.js'},
]

FRAMEWORK_SIGNATURES = {
    "Laravel": [
        "laravel_session",
        "/vendor/laravel",
        "/livewire/livewire.js",
        "XSRF-TOKEN",
    ],
    "WordPress": [
        "wp-content",
        "wp-includes",
        "wp-json",
        "wp-admin",
        "wp-login.php",
    ],
    "CodeIgniter": [
        "ci_session",
    ],
    "Drupal": [
        "drupal-settings-json",
        "drupal.js",
        "/sites/default/",
    ],
    "Joomla": [
        "/media/system/js/",
    ],
    "Django": [
        "csrftoken",
        "__admin_media_prefix__",
    ],
    "Next.js": [
        "_next/static",
        "__next",
        "next-route-announcer",
    ],
    "Nuxt.js": [
        "_nuxt/",
    ],
    "React": [
        "__REACT_DEVTOOLS_GLOBAL_HOOK__",
        "data-reactroot",
        "_reactRootContainer",
    ],
    "Vue.js": [
        "__vue__",
        "data-v-",
    ],
    "Angular": [
        "ng-version",
        "ng-app",
    ],
    "Shopify": [
        "cdn.shopify.com",
    ],
    "Magento": [
        "mage/",
    ],
}

COOKIE_FRAMEWORK_MAP = {
    "laravel_session":      "Laravel",
    "wordpress_logged_in":  "WordPress",
    "csrftoken":            "Django",
    "ci_session":           "CodeIgniter",
}

POWERED_BY_FRAMEWORK_MAP = {
    "laravel":    "Laravel",
    "wordpress":  "WordPress",
    "django":     "Django",
    "asp.net":    "ASP.NET",
}

# ============================================================
# WAF DETECTION SIGNATURES
# ============================================================
WAF_SIGNATURES = {
    "Cloudflare": {
        "headers": {
            "server": ["cloudflare"],
            "cf-ray": [""],        # presence alone is enough
            "cf-cache-status": [],
        },
        "cookies": ["__cfduid", "cf_clearance", "__cf_bm"],
        "body_patterns": [
            r"cloudflare ray id",
            r"cloudflare\.com/cdn-cgi",
            r"Attention Required! \| Cloudflare",
        ],
        "status_codes": [403, 503],
        "confidence": "HIGH"
    },
    "Sucuri": {
        "headers": {
            "server": ["sucuri"],
            "x-sucuri-id": [],
            "x-sucuri-cache": [],
        },
        "cookies": ["sucuri_cloudproxy_uuid"],
        "body_patterns": [
            r"sucuri websitefi",
            r"Access Denied - Sucuri Website Firewall",
        ],
        "status_codes": [403],
        "confidence": "HIGH"
    },
    "Imperva / Incapsula": {
        "headers": {
            "server": ["incapsula", "imperva"],
            "x-iinfo": [],
            "x-cdn": ["incapsula"],
        },
        "cookies": ["incap_ses_", "visid_incap_", "nlbi_"],
        "body_patterns": [
            r"incapsula incident id",
            r"/_Incapsula_Resource",
            r"Request unsuccessful\. Incapsula incident",
        ],
        "status_codes": [403],
        "confidence": "HIGH"
    },
    "Akamai": {
        "headers": {
            "server": ["akamai"],
            "x-check-cacheable": [],
            "x-akamai-transformed": [],
            "via": ["akamai"],
        },
        "cookies": ["ak_bmsc", "bm_sz", "bm_sv"],
        "body_patterns": [
            r"akamai technologies",
            r"The requested URL was rejected",
        ],
        "status_codes": [403],
        "confidence": "HIGH"
    },
    "AWS WAF": {
        "headers": {
            "server": ["awselb", "aws"],
            "x-amzn-requestid": [],
            "x-amz-cf-id": [],
            "x-amz-cf-pop": [],
        },
        "cookies": ["aws-waf-token", "AWSALB", "AWSALBCORS"],
        "body_patterns": [
            r"aws waf",
            r"Request blocked",
        ],
        "status_codes": [403],
        "confidence": "MEDIUM"
    },
    "Wordfence": {
        "headers": {
            "server": ["wordfence"],
        },
        "cookies": ["wfvt_", "wordfence_verifiedHuman"],
        "body_patterns": [
            r"generated by Wordfence",
            r"Wordfence Security",
            r"This site is protected by Wordfence",
            r"wordfence\.com",
        ],
        "status_codes": [403],
        "confidence": "HIGH"
    },
    "ModSecurity": {
        "headers": {
            "server": ["mod_security", "modsecurity", "mod-security"],
            "x-mod-security-message": [],
            "x-modsecurity-action": [],
        },
        "cookies": [],
        "body_patterns": [
            r"mod_security",
            r"ModSecurity",
            r"Not Acceptable!.*mod_security",
            r"This error was generated by Mod_Security",
        ],
        "status_codes": [406, 501],
        "confidence": "MEDIUM"
    },
    "F5 BIG-IP ASM": {
        "headers": {
            "server": ["bigip", "f5"],
            "x-cnection": [],
        },
        "cookies": ["TS", "BIGipServer"],
        "body_patterns": [
            r"The requested URL was rejected",
            r"F5 Networks",
            r"BigIP",
        ],
        "status_codes": [403],
        "confidence": "MEDIUM"
    },
    "Barracuda WAF": {
        "headers": {
            "server": ["barracuda"],
            "x-barracuda-appid": [],
        },
        "cookies": ["barra_counter_session"],
        "body_patterns": [
            r"barracuda",
            r"Barracuda Networks",
        ],
        "status_codes": [403],
        "confidence": "MEDIUM"
    },
    "Fortinet FortiGate": {
        "headers": {
            "server": ["fortinet", "fortigate", "fortiweb"],
        },
        "cookies": ["FORTITOKEN"],
        "body_patterns": [
            r"FortiGate",
            r"FortiWeb",
            r"Fortigate",
        ],
        "status_codes": [403],
        "confidence": "MEDIUM"
    },
    "Nginx + naxsi": {
        "headers": {},
        "cookies": [],
        "body_patterns": [
            r"NAXSI",
            r"nginx-naxsi",
        ],
        "status_codes": [400],
        "confidence": "MEDIUM"
    },
    "Cloudfront": {
        "headers": {
            "via": ["cloudfront"],
            "x-amz-cf-id": [],
            "x-cache": ["cloudfront"],
        },
        "cookies": [],
        "body_patterns": [
            r"CloudFront",
            r"Request blocked by CloudFront",
        ],
        "status_codes": [403],
        "confidence": "HIGH"
    },
}

def detect_waf(headers, cookies, html_content, status_code):
    """
    Checks response headers, cookies, HTML body patterns and status codes
    to identify which WAF (if any) is protecting the target.
    Returns waf_info dict and list of issues.
    """
    waf_info = {
        "detected": False,
        "name": None,
        "confidence": None,
        "evidence": []
    }
    issues = []

    html_lower = (html_content or "").lower()
    server_header = headers.get("Server", "").lower()
    via_header = headers.get("Via", "").lower()
    cookie_str = " ".join(cookies if isinstance(cookies, list) else [str(cookies)]).lower()

    for waf_name, sig in WAF_SIGNATURES.items():
        evidence = []
        matched = False

        # Check response headers
        for hdr_key, hdr_values in sig.get("headers", {}).items():
            actual = headers.get(hdr_key, "") or headers.get(hdr_key.title(), "")
            if not actual:
                # Also try lowercase key
                actual = ""
                for k, v in headers.items():
                    if k.lower() == hdr_key.lower():
                        actual = v
                        break
            if actual:
                if not hdr_values:
                    # Presence of header alone is sufficient
                    evidence.append(f"Header '{hdr_key}' present")
                    matched = True
                else:
                    for val in hdr_values:
                        if val.lower() in actual.lower():
                            evidence.append(f"Header '{hdr_key}: {actual[:50]}'")
                            matched = True
                            break

        # Check cookies
        for ck in sig.get("cookies", []):
            if ck.lower() in cookie_str:
                evidence.append(f"Cookie pattern '{ck}'")
                matched = True

        # Check body patterns
        for pattern in sig.get("body_patterns", []):
            if re.search(pattern, html_lower, re.IGNORECASE):
                evidence.append(f"Body pattern: '{pattern[:50]}'")
                matched = True
                break  # one body match is enough per WAF

        if matched:
            waf_info["detected"] = True
            waf_info["name"] = waf_name
            waf_info["confidence"] = sig["confidence"]
            waf_info["evidence"] = evidence
            break  # stop at first match

    if not waf_info["detected"]:
        waf_info["name"] = "None detected"
        issues.append(make_issue(
            "LOW",
            "No WAF detected",
            "No Web Application Firewall signature found. The site may be unprotected against common web attacks.",
            "Consider deploying a WAF such as Cloudflare, AWS WAF, or ModSecurity.",
            "A05:2021 Security Misconfiguration",
            "CWE-16"
        ))

    return waf_info, issues


# ============================================================
# DNS SECURITY MODULE
# ============================================================
def check_dns_security(hostname):
    """
    NEW FEATURE 3: DNS Security checks for SPF, DMARC, CAA.
    Uses dnspython if available, falls back to socket-based DNS.
    Checks:
      - SPF record (TXT on domain)
      - DMARC record (TXT on _dmarc.domain)
      - CAA record (limits which CAs can issue certs)
    """
    dns_info = {
        "spf": {"found": False, "record": None, "valid": False, "issues_detail": []},
        "dmarc": {"found": False, "record": None, "policy": None, "issues_detail": []},
        "caa": {"found": False, "records": [], "issues_detail": []},
        "dnssec": {"enabled": False, "issues_detail": []},
        "error": None
    }
    issues = []

    try:
        import dns.resolver
        import dns.exception
        HAS_DNSPYTHON = True
    except ImportError:
        HAS_DNSPYTHON = False
        dns_info["error"] = "dnspython not installed — install with: pip install dnspython"
        issues.append(make_issue(
            "INFO",
            "DNS security check skipped: dnspython not installed",
            "SPF, DMARC, and CAA records could not be checked.",
            "Install dnspython: pip install dnspython",
            "A05:2021 Security Misconfiguration",
            "CWE-16"
        ))
        return dns_info, issues

    resolver = dns.resolver.Resolver()
    resolver.timeout = 5
    resolver.lifetime = 5

    # ---- SPF ----
    try:
        answers = resolver.resolve(hostname, "TXT")
        for rdata in answers:
            txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
            if txt.startswith("v=spf1"):
                dns_info["spf"]["found"] = True
                dns_info["spf"]["record"] = txt

                # Validate SPF
                if "+all" in txt:
                    dns_info["spf"]["issues_detail"].append("SPF uses '+all' — allows ANY server to send mail on your behalf")
                    issues.append(make_issue(
                        "CRITICAL",
                        f"SPF record uses '+all' (allows all senders): {txt[:80]}",
                        "Any mail server can send email as your domain, enabling spoofing.",
                        "Change '+all' to '-all' or '~all' in your SPF record.",
                        "A05:2021 Security Misconfiguration",
                        "CWE-290"
                    ))
                elif "?all" in txt:
                    dns_info["spf"]["issues_detail"].append("SPF uses '?all' — neutral policy")
                    issues.append(make_issue(
                        "MEDIUM",
                        f"SPF record uses '?all' (neutral — no enforcement): {txt[:80]}",
                        "Neutral SPF provides no protection against spoofing.",
                        "Change '?all' to '-all' for strict SPF enforcement.",
                        "A05:2021 Security Misconfiguration",
                        "CWE-290"
                    ))
                elif "~all" in txt:
                    dns_info["spf"]["valid"] = True
                    dns_info["spf"]["issues_detail"].append("SPF uses '~all' (softfail — recommended minimum)")
                elif "-all" in txt:
                    dns_info["spf"]["valid"] = True
                    dns_info["spf"]["issues_detail"].append("SPF uses '-all' (hard fail — strict)")
                else:
                    dns_info["spf"]["issues_detail"].append("SPF has no 'all' mechanism — incomplete policy")
                    issues.append(make_issue(
                        "MEDIUM",
                        "SPF record missing 'all' mechanism",
                        "Incomplete SPF policy may allow unauthorized mail senders.",
                        "Add '-all' or '~all' to your SPF record.",
                        "A05:2021 Security Misconfiguration",
                        "CWE-290"
                    ))
                break

        if not dns_info["spf"]["found"]:
            issues.append(make_issue(
                "HIGH",
                f"No SPF record found for {hostname}",
                "Without SPF, anyone can send spoofed email from your domain.",
                "Add an SPF TXT record to your DNS (e.g. 'v=spf1 include:_spf.yourdomain.com -all').",
                "A05:2021 Security Misconfiguration",
                "CWE-290"
            ))
    except Exception as e:
        dns_info["spf"]["issues_detail"].append(f"SPF lookup failed: {e}")

    # ---- DMARC ----
    try:
        dmarc_domain = f"_dmarc.{hostname}"
        answers = resolver.resolve(dmarc_domain, "TXT")
        for rdata in answers:
            txt = b"".join(rdata.strings).decode("utf-8", errors="ignore")
            if "v=DMARC1" in txt:
                dns_info["dmarc"]["found"] = True
                dns_info["dmarc"]["record"] = txt

                policy_match = re.search(r"p=(\w+)", txt)
                if policy_match:
                    policy = policy_match.group(1).lower()
                    dns_info["dmarc"]["policy"] = policy
                    if policy == "none":
                        issues.append(make_issue(
                            "MEDIUM",
                            f"DMARC policy is 'none' (monitor-only, no enforcement): {txt[:80]}",
                            "Spoofed emails are not blocked or quarantined.",
                            "Change DMARC policy to 'quarantine' or 'reject'.",
                            "A05:2021 Security Misconfiguration",
                            "CWE-290"
                        ))
                    elif policy == "quarantine":
                        dns_info["dmarc"]["issues_detail"].append("DMARC policy is 'quarantine' (good)")
                    elif policy == "reject":
                        dns_info["dmarc"]["issues_detail"].append("DMARC policy is 'reject' (strict — best)")
                break

        if not dns_info["dmarc"]["found"]:
            issues.append(make_issue(
                "HIGH",
                f"No DMARC record found for {hostname}",
                "Without DMARC, email spoofing is unmitigated even with SPF/DKIM.",
                "Add a DMARC TXT record at _dmarc.yourdomain.com (e.g. 'v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com').",
                "A05:2021 Security Misconfiguration",
                "CWE-290"
            ))
    except Exception as e:
        dns_info["dmarc"]["issues_detail"].append(f"DMARC lookup failed: {e}")

    # ---- CAA ----
    try:
        answers = resolver.resolve(hostname, "CAA")
        caa_records = []
        for rdata in answers:
            record_str = str(rdata)
            caa_records.append(record_str)
        dns_info["caa"]["found"] = True
        dns_info["caa"]["records"] = caa_records
    except dns.resolver.NoAnswer:
        issues.append(make_issue(
            "LOW",
            f"No CAA record found for {hostname}",
            "Any Certificate Authority can issue TLS certificates for your domain.",
            "Add CAA DNS records to restrict which CAs can issue certificates (e.g. '0 issue \"letsencrypt.org\"').",
            "A02:2021 Cryptographic Failures",
            "CWE-295"
        ))
    except Exception as e:
        dns_info["caa"]["issues_detail"] = [f"CAA lookup failed: {e}"]

    # ---- DNSSEC (basic detection via AD flag) ----
    try:
        request = dns.message.make_query(hostname, dns.rdatatype.A, want_dnssec=True)
        response = dns.query.udp(request, "8.8.8.8", timeout=5)
        if response.flags & dns.flags.AD:
            dns_info["dnssec"]["enabled"] = True
        else:
            issues.append(make_issue(
                "LOW",
                f"DNSSEC not enabled for {hostname}",
                "DNS responses can be spoofed without DNSSEC.",
                "Enable DNSSEC at your DNS registrar/provider.",
                "A02:2021 Cryptographic Failures",
                "CWE-350"
            ))
    except Exception as e:
        dns_info["dnssec"]["issues_detail"] = [f"DNSSEC check failed: {e}"]

    return dns_info, issues


# ============================================================
# SECRET SCANNING
# ============================================================
SECRET_PATTERNS = [
    {
        "name": "AWS Access Key ID",
        "pattern": r'(?<![A-Z0-9])(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])',
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "AWS Secret Access Key",
        "pattern": r'(?i)aws[_\-\s]?secret[_\-\s]?(?:access[_\-\s]?)?key["\s:=]+([A-Za-z0-9/+=]{40})',
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "false_positive_filters": ["example", "your_key", "placeholder", "xxxxxxxxx"]
    },
    {
        "name": "Google API Key",
        "pattern": r'AIza[0-9A-Za-z\-_]{35}',
        "severity": "HIGH",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "Google OAuth Client ID",
        "pattern": r'[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com',
        "severity": "MEDIUM",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "GitHub Personal Access Token",
        "pattern": r'ghp_[0-9A-Za-z]{36}',
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "GitHub OAuth Token",
        "pattern": r'gho_[0-9A-Za-z]{36}',
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "GitHub App Token",
        "pattern": r'(ghs|ghu)_[0-9A-Za-z]{36}',
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "Slack Token",
        "pattern": r'xox[baprs]-[0-9A-Za-z\-]{10,}',
        "severity": "HIGH",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "Slack Webhook",
        "pattern": r'https://hooks\.slack\.com/services/T[A-Z0-9]{8}/B[A-Z0-9]{8}/[A-Za-z0-9]{24}',
        "severity": "HIGH",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "Stripe Secret Key",
        "pattern": r'sk_(live|test)_[0-9A-Za-z]{24,}',
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "Stripe Publishable Key",
        "pattern": r'pk_(live|test)_[0-9A-Za-z]{24,}',
        "severity": "MEDIUM",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "Twilio API Key",
        "pattern": r'SK[0-9a-f]{32}',
        "severity": "HIGH",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "SendGrid API Key",
        "pattern": r'SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}',
        "severity": "HIGH",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "Mailchimp API Key",
        "pattern": r'[0-9a-f]{32}-us[0-9]{1,2}',
        "severity": "HIGH",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "JWT Token",
        "pattern": r'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}',
        "severity": "HIGH",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "Private Key (PEM)",
        "pattern": r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
        "severity": "CRITICAL",
        "cwe": "CWE-321",
        "false_positive_filters": ["example", "test", "sample"]
    },
    {
        "name": "Generic Password in Source",
        "pattern": r'(?i)(?:password|passwd|pwd)\s*[=:]\s*["\']([^"\']{8,})["\']',
        "severity": "HIGH",
        "cwe": "CWE-259",
        "false_positive_filters": [
            "password", "your_password", "example", "changeme", "placeholder",
            "xxxxxxxxx", "****", "········", "enter_password", "secret_here",
            "your-password", "mypassword", "<password>", "${password}"
        ]
    },
    {
        "name": "Generic API Key in Source",
        "pattern": r'(?i)(?:api_key|apikey|api-key)\s*[=:]\s*["\']([A-Za-z0-9_\-]{16,})["\']',
        "severity": "HIGH",
        "cwe": "CWE-312",
        "false_positive_filters": [
            "your_api_key", "YOUR_API_KEY", "example", "placeholder",
            "xxxxxxxxx", "insert_here", "api_key_here"
        ]
    },
    {
        "name": "Bearer Token in Source",
        "pattern": r'(?i)(?:bearer|authorization)\s*[=:]\s*["\']([A-Za-z0-9_\-\.]{20,})["\']',
        "severity": "HIGH",
        "cwe": "CWE-312",
        "false_positive_filters": ["example", "placeholder", "your_token"]
    },
    {
        "name": "Database Connection String",
        "pattern": r'(?i)(?:mongodb|mysql|postgresql|redis|mssql)\+?://[^"\'<\s]{10,}',
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "false_positive_filters": ["example", "localhost", "127.0.0.1", "yourdatabase"]
    },
    {
        "name": "Firebase Config",
        "pattern": r'"apiKey"\s*:\s*"AIza[0-9A-Za-z\-_]{35}"',
        "severity": "MEDIUM",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "Square Access Token",
        "pattern": r'sq0atp-[0-9A-Za-z\-_]{22}',
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "PayPal/Braintree Token",
        "pattern": r'access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}',
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "Azure Storage Key",
        "pattern": r'DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}',
        "severity": "CRITICAL",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "Heroku API Key",
        "pattern": r'(?i)heroku.*["\'][0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}["\']',
        "severity": "HIGH",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "NPM Auth Token",
        "pattern": r'//registry\.npmjs\.org/:_authToken=[A-Za-z0-9\-_]{36,}',
        "severity": "HIGH",
        "cwe": "CWE-312",
        "false_positive_filters": []
    },
    {
        "name": "SSH Private Key",
        "pattern": r'-----BEGIN OPENSSH PRIVATE KEY-----',
        "severity": "CRITICAL",
        "cwe": "CWE-321",
        "false_positive_filters": []
    },
]

def scan_secrets(html_content, url=""):
    """
    Secret Scanning
    Scans HTML/JS content for leaked credentials, API keys, tokens, etc.
    Returns secret_info dict and list of issues.
    """
    secret_info = {
        "secrets_found": [],
        "total_count": 0,
        "scanned_bytes": len(html_content.encode("utf-8", errors="ignore")) if html_content else 0
    }
    issues = []

    if not html_content:
        return secret_info, issues

    seen_values = set()  # deduplicate identical findings

    for pattern_def in SECRET_PATTERNS:
        try:
            matches = re.finditer(pattern_def["pattern"], html_content, re.MULTILINE)
            for match in matches:
                # Get the full match or first group (actual secret value)
                full_match = match.group(0)
                secret_value = match.group(1) if match.lastindex and match.lastindex >= 1 else full_match

                # Apply false-positive filters
                fp_hit = False
                for fp in pattern_def.get("false_positive_filters", []):
                    if fp.lower() in secret_value.lower():
                        fp_hit = True
                        break
                if fp_hit:
                    continue

                # Deduplicate by secret value hash
                val_hash = hashlib.sha256(secret_value.encode()).hexdigest()[:16]
                if val_hash in seen_values:
                    continue
                seen_values.add(val_hash)

                # Mask the secret value for reporting (show first 6 + last 3 chars)
                if len(secret_value) > 12:
                    masked = secret_value[:6] + "..." + secret_value[-3:]
                else:
                    masked = secret_value[:3] + "***"

                # Get surrounding context (50 chars each side)
                start = max(0, match.start() - 50)
                end   = min(len(html_content), match.end() + 50)
                context = html_content[start:end].replace("\n", " ").strip()
                # Mask the actual secret in context
                context = context.replace(secret_value, masked)

                finding = {
                    "type": pattern_def["name"],
                    "severity": pattern_def["severity"],
                    "masked_value": masked,
                    "context": context[:150],
                    "cwe": pattern_def["cwe"]
                }
                secret_info["secrets_found"].append(finding)

                issues.append(make_issue(
                    pattern_def["severity"],
                    f"Secret exposed in page source: {pattern_def['name']} ({masked})",
                    "Leaked credentials/keys can enable unauthorized access to third-party services.",
                    f"Remove the {pattern_def['name']} from client-side code. Rotate/revoke the exposed secret immediately.",
                    "A02:2021 Cryptographic Failures",
                    pattern_def["cwe"]
                ))
        except re.error:
            continue

    secret_info["total_count"] = len(secret_info["secrets_found"])
    return secret_info, issues


# ============================================================
# GRAPHQL SECURITY CHECKS
# ============================================================
GRAPHQL_PATHS = [
    "/graphql",
    "/api/graphql",
    "/graphql/v1",
    "/graphql/v2",
    "/v1/graphql",
    "/v2/graphql",
    "/query",
    "/api/query",
    "/gql",
]

GRAPHQL_INTROSPECTION_QUERY = '{"query": "{__schema{types{name}}}"}'
GRAPHQL_INTROSPECTION_FULL = (
    '{"query": "{ __schema { queryType { name } types { name kind description '
    'fields { name description args { name type { name kind } } } } } }"}'
)
GRAPHQL_BATCH_QUERY = '[{"query":"{__typename}"},{"query":"{__typename}"}]'
GRAPHQL_DEPTH_QUERY = '{"query": "{ a { a { a { a { a { a { a { a { a { a { __typename } } } } } } } } } } }"}'
GRAPHQL_ALIAS_QUERY = '{"query": "{ ' + " ".join([f'a{i}: __typename' for i in range(100)]) + ' }"}'

async def check_graphql(session, base_url):
    """
    GraphQL Security Checks
    Detects GraphQL endpoints and tests for:
      - Introspection enabled (information disclosure)
      - Query batching enabled (DoS risk)
      - No query depth limiting (DoS via deeply nested queries)
      - No query complexity limiting (alias-based DoS)
      - No authentication on introspection
    """
    graphql_info = {
        "found": False,
        "endpoint": None,
        "introspection_enabled": False,
        "batching_enabled": False,
        "depth_limiting": True,
        "complexity_limiting": True,
        "schema_types": [],
        "playground_exposed": False,
        "error": None
    }
    issues = []

    parsed = urlparse(base_url)
    base = f"{parsed.scheme}://{parsed.netloc}"

    for path in GRAPHQL_PATHS:
        endpoint = base + path
        try:
            # First probe: GET to detect playground or HTML response
            async with session.get(
                endpoint,
                timeout=aiohttp.ClientTimeout(total=8),
                allow_redirects=False
            ) as resp:
                if resp.status in (200, 400, 405):
                    content_type = resp.headers.get("Content-Type", "").lower()
                    body = await resp.text(errors="ignore")
                    body_lower = body.lower()

                    # Detect GraphQL Playground / GraphiQL
                    if any(p in body_lower for p in ["graphiql", "graphql playground", "graphql-playground", "altair"]):
                        graphql_info["found"] = True
                        graphql_info["endpoint"] = endpoint
                        graphql_info["playground_exposed"] = True
                        issues.append(make_issue(
                            "MEDIUM",
                            f"GraphQL playground/IDE exposed at {path}",
                            "GraphQL IDE exposes schema exploration and query execution to anyone.",
                            "Disable GraphQL IDE/playground in production environments.",
                            "A05:2021 Security Misconfiguration",
                            "CWE-200"
                        ))

            # Second probe: POST introspection query
            async with session.post(
                endpoint,
                data=GRAPHQL_INTROSPECTION_QUERY,
                headers={"Content-Type": "application/json"},
                timeout=aiohttp.ClientTimeout(total=8),
                allow_redirects=False
            ) as resp:
                if resp.status == 200:
                    content_type = resp.headers.get("Content-Type", "").lower()
                    if "json" in content_type:
                        try:
                            data = await resp.json()
                            if "data" in data and "__schema" in str(data):
                                graphql_info["found"] = True
                                graphql_info["endpoint"] = endpoint
                                graphql_info["introspection_enabled"] = True

                                # Extract type names
                                types = data.get("data", {}).get("__schema", {}).get("types", [])
                                graphql_info["schema_types"] = [
                                    t.get("name", "") for t in types
                                    if t.get("name") and not t["name"].startswith("__")
                                ][:20]

                                issues.append(make_issue(
                                    "MEDIUM",
                                    f"GraphQL introspection enabled at {path}",
                                    "Attackers can enumerate the entire GraphQL schema, discovering all types, queries, and mutations.",
                                    "Disable introspection in production or restrict it to authenticated/admin users.",
                                    "A05:2021 Security Misconfiguration",
                                    "CWE-200"
                                ))
                        except Exception:
                            pass

            if not graphql_info["found"]:
                continue

            # Third probe: Query batching
            async with session.post(
                endpoint,
                data=GRAPHQL_BATCH_QUERY,
                headers={"Content-Type": "application/json"},
                timeout=aiohttp.ClientTimeout(total=8),
                allow_redirects=False
            ) as resp:
                if resp.status == 200:
                    try:
                        data = await resp.json()
                        if isinstance(data, list) and len(data) >= 2:
                            graphql_info["batching_enabled"] = True
                            issues.append(make_issue(
                                "MEDIUM",
                                f"GraphQL query batching enabled at {path}",
                                "Batch queries can be used to amplify brute force attacks and bypass rate limiting.",
                                "Disable query batching or limit batch size in production.",
                                "A04:2021 Insecure Design",
                                "CWE-770"
                            ))
                    except Exception:
                        pass

            # Fourth probe: Query depth
            async with session.post(
                endpoint,
                data=GRAPHQL_DEPTH_QUERY,
                headers={"Content-Type": "application/json"},
                timeout=aiohttp.ClientTimeout(total=8),
                allow_redirects=False
            ) as resp:
                if resp.status == 200:
                    try:
                        data = await resp.json()
                        if "data" in data and "errors" not in data:
                            graphql_info["depth_limiting"] = False
                            issues.append(make_issue(
                                "MEDIUM",
                                f"GraphQL has no query depth limiting at {path}",
                                "Deeply nested queries can consume excessive server resources (DoS).",
                                "Implement query depth limiting (e.g. graphql-depth-limit).",
                                "A04:2021 Insecure Design",
                                "CWE-770"
                            ))
                    except Exception:
                        pass

            # Fifth probe: Alias-based complexity
            async with session.post(
                endpoint,
                data=GRAPHQL_ALIAS_QUERY,
                headers={"Content-Type": "application/json"},
                timeout=aiohttp.ClientTimeout(total=8),
                allow_redirects=False
            ) as resp:
                if resp.status == 200:
                    try:
                        data = await resp.json()
                        if "data" in data and "errors" not in data:
                            graphql_info["complexity_limiting"] = False
                            issues.append(make_issue(
                                "LOW",
                                f"GraphQL has no query complexity limiting at {path}",
                                "High-alias queries can be used for DoS attacks.",
                                "Implement query complexity analysis and limits.",
                                "A04:2021 Insecure Design",
                                "CWE-770"
                            ))
                    except Exception:
                        pass

            break  # Found endpoint, stop probing further paths

        except Exception:
            continue

    return graphql_info, issues


# ============================================================
# ISSUE FACTORY
# ============================================================
def make_issue(severity, message, impact, recommendation, owasp, cwe):
    return {
        "severity": severity,
        "message": message,
        "impact": impact,
        "recommendation": recommendation,
        "owasp": owasp,
        "cwe": cwe,
    }


# ============================================================
# VERSION COMPARISON HELPER
# ============================================================
def version_tuple(v):
    try:
        return tuple(int(x) for x in str(v).split(".")[:3])
    except Exception:
        return (0, 0, 0)


def version_lte(v1, v2):
    return version_tuple(v1) <= version_tuple(v2)


# ============================================================
# CSP ANALYSIS
# ============================================================
def parse_csp(value):
    directives = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives[tokens[0]] = tokens[1:]
    return directives


def validate_nonce(nonce_value):
    nonce = nonce_value.replace("'nonce-", "").replace("'", "")
    try:
        decoded = base64.b64decode(nonce)
        return len(decoded) >= 16
    except Exception:
        return False


def validate_hash(hash_value):
    match = re.match(r"'(sha256|sha384|sha512)-([A-Za-z0-9+/=]+)'", hash_value)
    if not match:
        return False, "Malformed hash source"
    algo, b64 = match.group(1), match.group(2)
    try:
        decoded = base64.b64decode(b64)
        expected_lengths = {"sha256": 32, "sha384": 48, "sha512": 64}
        if len(decoded) != expected_lengths.get(algo, 32):
            return False, f"Hash length mismatch for {algo}"
        return True, None
    except Exception:
        return False, "Invalid base64 in hash"


def analyze_csp(value):
    issues = []
    directives = parse_csp(value)

    required = ["default-src", "object-src", "base-uri", "frame-ancestors"]
    for directive in required:
        if directive not in directives:
            issues.append(make_issue(
                "HIGH",
                f"Missing {directive}",
                "Important browser protections are absent.",
                f"Add `{directive}` to the Content-Security-Policy.",
                "A05:2021 Security Misconfiguration",
                "CWE-693"
            ))

    has_nonce = False
    has_hash = False

    for directive, sources in directives.items():
        for source in sources:
            if source.startswith("'nonce-"):
                has_nonce = True
                if not validate_nonce(source):
                    issues.append(make_issue(
                        "HIGH",
                        f"Weak or malformed nonce in {directive}: {source}",
                        "Short/predictable nonces can be brute-forced, defeating CSP.",
                        "Use cryptographically random nonces of at least 128 bits (base64-encoded).",
                        "A03:2021 Injection",
                        "CWE-330"
                    ))
            if source.startswith("'sha"):
                has_hash = True
                valid, err = validate_hash(source)
                if not valid:
                    issues.append(make_issue(
                        "MEDIUM",
                        f"Malformed hash source in {directive}: {source} ({err})",
                        "Invalid hash sources are ignored by browsers, weakening CSP.",
                        "Ensure hash sources follow the format 'sha256-<base64>'.",
                        "A05:2021 Security Misconfiguration",
                        "CWE-693"
                    ))

        if "'unsafe-inline'" in sources:
            if not has_nonce and not has_hash:
                issues.append(make_issue(
                    "HIGH",
                    f"unsafe-inline used in {directive} without nonce/hash override",
                    "Inline JavaScript/CSS can enable XSS attacks.",
                    "Use nonces or hashes instead of unsafe-inline.",
                    "A03:2021 Injection",
                    "CWE-79"
                ))
            else:
                issues.append(make_issue(
                    "LOW",
                    f"unsafe-inline present in {directive} (overridden by nonce/hash in modern browsers)",
                    "Legacy browsers without nonce/hash support may still allow inline scripts.",
                    "Consider removing unsafe-inline entirely for strict CSP.",
                    "A03:2021 Injection",
                    "CWE-79"
                ))

        if "'unsafe-eval'" in sources:
            issues.append(make_issue(
                "HIGH",
                f"unsafe-eval used in {directive}",
                "Dynamic code execution is allowed.",
                "Remove unsafe-eval.",
                "A03:2021 Injection",
                "CWE-95"
            ))

        if "*" in sources:
            issues.append(make_issue(
                "MEDIUM",
                f"Wildcard used in {directive}",
                "Resources may load from any domain.",
                "Restrict to trusted origins only.",
                "A05:2021 Security Misconfiguration",
                "CWE-16"
            ))

        if "data:" in sources:
            issues.append(make_issue(
                "LOW",
                f"data: URI allowed in {directive}",
                "Embedded resources may increase attack surface.",
                "Avoid data: unless necessary.",
                "A05:2021 Security Misconfiguration",
                "CWE-16"
            ))

        if "blob:" in sources:
            issues.append(make_issue(
                "LOW",
                f"blob: URI allowed in {directive}",
                "Blob URLs can complicate policy enforcement.",
                "Restrict blob: if not required.",
                "A05:2021 Security Misconfiguration",
                "CWE-16"
            ))

    return issues


# ============================================================
# HSTS ANALYSIS
# ============================================================
def analyze_hsts(value):
    issues = []
    lower = value.lower()

    if "includesubdomains" not in lower:
        issues.append(make_issue(
            "MEDIUM",
            "Missing includeSubDomains",
            "Subdomains may still be accessible over HTTP.",
            "Add includeSubDomains.",
            "A05:2021 Security Misconfiguration",
            "CWE-16"
        ))

    if "preload" not in lower:
        issues.append(make_issue(
            "LOW",
            "Missing preload",
            "Site is not eligible for browser preload lists.",
            "Add preload if you meet preload requirements.",
            "A05:2021 Security Misconfiguration",
            "CWE-16"
        ))

    match = re.search(r"max-age=(\d+)", lower)
    if match:
        max_age = int(match.group(1))
        if max_age < 31536000:
            issues.append(make_issue(
                "MEDIUM",
                f"max-age too low ({max_age})",
                "HSTS protection duration is shorter than recommended.",
                "Use max-age=31536000 or higher.",
                "A02:2021 Cryptographic Failures",
                "CWE-319"
            ))
    else:
        issues.append(make_issue(
            "HIGH",
            "Missing max-age",
            "HSTS cannot function correctly.",
            "Set max-age=31536000.",
            "A02:2021 Cryptographic Failures",
            "CWE-319"
        ))

    return issues


# ============================================================
# REFERRER POLICY ANALYSIS
# ============================================================
def analyze_referrer_policy(value):
    recommended = {"strict-origin", "strict-origin-when-cross-origin"}
    if value.strip() not in recommended:
        return [make_issue(
            "MEDIUM",
            f"Weak Referrer-Policy: {value}",
            "Sensitive URL information may leak.",
            "Use strict-origin-when-cross-origin.",
            "A01:2021 Broken Access Control",
            "CWE-200"
        )]
    return []


# ============================================================
# PERMISSIONS POLICY ANALYSIS
# ============================================================
def analyze_permissions_policy(value):
    issues = []
    for feature in ["camera", "microphone", "geolocation"]:
        if feature not in value:
            issues.append(make_issue(
                "LOW",
                f"{feature} not explicitly restricted",
                "Browser feature may remain available.",
                f"Add `{feature}=()` to Permissions-Policy.",
                "A05:2021 Security Misconfiguration",
                "CWE-284"
            ))
    return issues


# ============================================================
# CORS ANALYSIS
# ============================================================
def analyze_cors(headers, request_origin="https://evil.com"):
    issues = []
    cors_info = {
        "acao": headers.get("Access-Control-Allow-Origin", ""),
        "acac": headers.get("Access-Control-Allow-Credentials", ""),
        "acam": headers.get("Access-Control-Allow-Methods", ""),
        "acah": headers.get("Access-Control-Allow-Headers", ""),
        "acma": headers.get("Access-Control-Max-Age", ""),
        "vary": headers.get("Vary", ""),
    }

    acao = cors_info["acao"]
    acac = cors_info["acac"].lower()
    vary = cors_info["vary"].lower()

    if not acao:
        cors_info["status"] = "NOT_CONFIGURED"
        return cors_info, issues

    cors_info["status"] = "CONFIGURED"

    if acao == "*" and acac == "true":
        issues.append(make_issue(
            "CRITICAL",
            "CORS: Wildcard origin (*) with credentials=true",
            "Browsers reject this combination per spec, but misconfigured servers may still expose data.",
            "Use explicit origins instead of * when credentials are required.",
            "A05:2021 Security Misconfiguration",
            "CWE-942"
        ))
    elif acao == "*":
        issues.append(make_issue(
            "MEDIUM",
            "CORS: Wildcard origin (*) allows any domain to read responses",
            "Any website can make credentialless cross-origin requests and read responses.",
            "Restrict Access-Control-Allow-Origin to trusted domains.",
            "A05:2021 Security Misconfiguration",
            "CWE-942"
        ))

    if acao == "null":
        issues.append(make_issue(
            "HIGH",
            "CORS: null origin is allowed",
            "Sandboxed iframes and local HTML files can bypass CORS with null origin.",
            "Do not allow null as a trusted CORS origin.",
            "A05:2021 Security Misconfiguration",
            "CWE-942"
        ))

    if acac == "true" and acao not in ("*", ""):
        if "origin" not in vary:
            issues.append(make_issue(
                "MEDIUM",
                "CORS: Missing 'Vary: Origin' header with credentialed CORS",
                "Caches may serve incorrect CORS responses to different origins.",
                "Add 'Vary: Origin' when dynamically setting Access-Control-Allow-Origin.",
                "A05:2021 Security Misconfiguration",
                "CWE-346"
            ))

    acam = cors_info["acam"].upper()
    dangerous_methods = [m for m in ["DELETE", "PUT", "PATCH"] if m in acam]
    if dangerous_methods:
        issues.append(make_issue(
            "MEDIUM",
            f"CORS: Dangerous methods allowed: {', '.join(dangerous_methods)}",
            "Cross-origin requests can perform state-changing operations.",
            "Restrict Access-Control-Allow-Methods to only required methods.",
            "A05:2021 Security Misconfiguration",
            "CWE-942"
        ))

    acah = cors_info["acah"]
    if "authorization" in acah.lower():
        issues.append(make_issue(
            "HIGH",
            "CORS: Authorization header allowed in cross-origin requests",
            "Sensitive authentication tokens may be exposed to cross-origin sites.",
            "Only allow specific headers needed for your API.",
            "A05:2021 Security Misconfiguration",
            "CWE-942"
        ))

    return cors_info, issues


# ============================================================
# TLS / SSL CERTIFICATE + CIPHER INSPECTION
# ============================================================
def analyze_tls(hostname, port=443):
    issues = []
    tls_info = {
        "tls_version":   "Unknown",
        "cipher_suite":  "Unknown",
        "cipher_bits":   "Unknown",
        "issuer":        "Unknown",
        "subject":       "Unknown",
        "expires":       "Unknown",
        "days_remaining":"Unknown",
        "status":        "Unknown",
        "san":           "Unknown",
        "key_exchange":  "Unknown"
    }

    WEAK_CIPHERS = {"RC4", "DES", "3DES", "NULL", "EXPORT", "ANON", "MD5"}

    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                tls_version = ssock.version()
                tls_info["tls_version"] = tls_version

                cipher = ssock.cipher()
                if cipher:
                    cipher_name, cipher_proto, cipher_bits = cipher
                    tls_info["cipher_suite"] = cipher_name
                    tls_info["cipher_bits"] = str(cipher_bits)

                    cipher_upper = cipher_name.upper()
                    for weak in WEAK_CIPHERS:
                        if weak in cipher_upper:
                            issues.append(make_issue(
                                "HIGH",
                                f"Weak cipher component detected: {weak} in {cipher_name}",
                                f"Cipher suites containing {weak} are considered cryptographically weak.",
                                "Configure server to use ECDHE/AES-GCM/ChaCha20 cipher suites.",
                                "A02:2021 Cryptographic Failures",
                                "CWE-326"
                            ))
                            break

                    if "CBC" in cipher_upper and tls_version in ["TLSv1", "TLSv1.1"]:
                        issues.append(make_issue(
                            "HIGH",
                            f"CBC cipher in legacy TLS ({tls_version}): {cipher_name}",
                            "CBC mode in TLS 1.1 and earlier is vulnerable to BEAST attacks.",
                            "Upgrade to TLS 1.2+ with GCM or ChaCha20 cipher suites.",
                            "A02:2021 Cryptographic Failures",
                            "CWE-327"
                        ))

                    if cipher_bits and int(cipher_bits) < 128:
                        issues.append(make_issue(
                            "HIGH",
                            f"Short cipher key: {cipher_bits} bits",
                            "Keys under 128 bits are considered cryptographically weak.",
                            "Use cipher suites with at least 128-bit keys.",
                            "A02:2021 Cryptographic Failures",
                            "CWE-326"
                        ))

                    if "ECDHE" in cipher_upper:
                        tls_info["key_exchange"] = "ECDHE (Perfect Forward Secrecy)"
                    elif "DHE" in cipher_upper:
                        tls_info["key_exchange"] = "DHE (Perfect Forward Secrecy)"
                    elif "RSA" in cipher_upper:
                        tls_info["key_exchange"] = "RSA (No Forward Secrecy)"
                        issues.append(make_issue(
                            "MEDIUM",
                            "RSA key exchange: no Perfect Forward Secrecy",
                            "Private key compromise exposes all past sessions.",
                            "Use ECDHE or DHE cipher suites for PFS.",
                            "A02:2021 Cryptographic Failures",
                            "CWE-311"
                        ))

                cert = ssock.getpeercert(binary_form=False)
                if not cert:
                    issues.append(make_issue(
                        "CRITICAL",
                        "No certificate presented",
                        "Server did not provide a TLS certificate.",
                        "Configure a valid TLS certificate.",
                        "A02:2021 Cryptographic Failures",
                        "CWE-296"
                    ))
                    return tls_info, issues

                subject = dict(x[0] for x in cert.get('subject', []))
                issuer  = dict(x[0] for x in cert.get('issuer', []))

                tls_info["subject"] = subject.get('commonName', 'Unknown')
                tls_info["issuer"]  = issuer.get('commonName', 'Unknown')

                san_list = []
                for san_type, san_value in cert.get('subjectAltName', []):
                    san_list.append(f"{san_type}:{san_value}")
                tls_info["san"] = ", ".join(san_list) if san_list else "None"

                expiry_str = cert.get('notAfter', '')
                if expiry_str:
                    expiry_date    = datetime.strptime(expiry_str, '%b %d %H:%M:%S %Y %Z')
                    tls_info["expires"] = expiry_date.strftime('%Y-%m-%d')
                    days_remaining = (expiry_date - datetime.now()).days
                    tls_info["days_remaining"] = str(days_remaining)

                    if days_remaining < 0:
                        tls_info["status"] = "EXPIRED"
                        issues.append(make_issue("CRITICAL", "Expired certificate", f"Certificate expired {abs(days_remaining)} days ago.", "Renew the TLS certificate immediately.", "A02:2021 Cryptographic Failures", "CWE-298"))
                    elif days_remaining < 7:
                        tls_info["status"] = "EXPIRING_SOON"
                        issues.append(make_issue("CRITICAL", f"Certificate expires in {days_remaining} days", "Certificate will expire within a week.", "Renew the TLS certificate soon.", "A02:2021 Cryptographic Failures", "CWE-298"))
                    elif days_remaining < 30:
                        tls_info["status"] = "EXPIRING"
                        issues.append(make_issue("HIGH", f"Certificate expires in {days_remaining} days", "Certificate will expire within a month.", "Plan to renew the TLS certificate.", "A02:2021 Cryptographic Failures", "CWE-298"))
                    elif days_remaining < 90:
                        tls_info["status"] = "EXPIRING_LATER"
                        issues.append(make_issue("MEDIUM", f"Certificate expires in {days_remaining} days", "Certificate will expire within 90 days.", "Consider renewing the TLS certificate.", "A02:2021 Cryptographic Failures", "CWE-298"))
                    else:
                        tls_info["status"] = "VALID"

                if issuer.get('commonName') == subject.get('commonName'):
                    tls_info["status"] = "SELF_SIGNED"
                    issues.append(make_issue("HIGH", "Self-signed certificate", "Certificate is not trusted by browsers.", "Use a certificate from a trusted Certificate Authority.", "A02:2021 Cryptographic Failures", "CWE-296"))

                if tls_version in ["TLSv1", "TLSv1.1"]:
                    issues.append(make_issue("HIGH", f"Weak TLS version: {tls_version}", "Old TLS versions are vulnerable to known attacks (BEAST, POODLE).", "Upgrade to TLS 1.2 or TLS 1.3.", "A02:2021 Cryptographic Failures", "CWE-326"))
                elif tls_version == "TLSv1.2":
                    issues.append(make_issue("LOW", "TLS 1.2 in use — TLS 1.3 preferred", "TLS 1.3 offers improved security and performance.", "Enable TLS 1.3 on your server.", "A02:2021 Cryptographic Failures", "CWE-326"))

    except ssl.SSLCertVerificationError as e:
        issues.append(make_issue("CRITICAL", f"Certificate verification failed: {str(e)}", "Browser will display an untrusted connection warning.", "Fix certificate chain or hostname mismatch.", "A02:2021 Cryptographic Failures", "CWE-296"))
    except socket.gaierror:
        issues.append(make_issue("CRITICAL", "Hostname could not be resolved", "Unable to connect to verify TLS.", "Verify the hostname is correct.", "A02:2021 Cryptographic Failures", "CWE-296"))
    except socket.timeout:
        issues.append(make_issue("CRITICAL", "Connection timeout", "Server did not respond.", "Check server availability.", "A02:2021 Cryptographic Failures", "CWE-296"))
    except Exception as e:
        issues.append(make_issue("CRITICAL", f"TLS analysis failed: {str(e)}", "Unable to retrieve TLS certificate information.", "Ensure the server is accessible and supports TLS.", "A02:2021 Cryptographic Failures", "CWE-296"))

    return tls_info, issues


# ============================================================
# HTTP/2 DETECTION
# ============================================================
async def analyze_http2(url):
    h2_info = {
        "supported":   None,
        "protocol":    "HTTP/1.1",
        "http3_hint":  False,
        "alt_svc":     "",
        "error":       None
    }
    issues = []

    try:
        async with httpx.AsyncClient(
            http2=True,
            verify=True,
            timeout=10,
            follow_redirects=True
        ) as client:
            response = await client.get(url)
            proto = response.http_version
            h2_info["protocol"] = proto
            h2_info["supported"] = proto == "HTTP/2"
            alt_svc = response.headers.get("alt-svc", "")
            h2_info["alt_svc"] = alt_svc
            if "h3" in alt_svc or "quic" in alt_svc.lower():
                h2_info["http3_hint"] = True

    except Exception as e:
        h2_info["error"] = str(e)
        h2_info["protocol"] = "Detection failed"

    if h2_info["supported"] is False:
        issues.append(make_issue(
            "LOW",
            "HTTP/2 not detected",
            "HTTP/1.1 is less efficient — slower multiplexing, no header compression.",
            "Enable HTTP/2 on your web server for improved performance and security.",
            "A05:2021 Security Misconfiguration",
            "CWE-16"
        ))

    return h2_info, issues


# ============================================================
# SECURITY.TXT DETECTION
# ============================================================
async def check_security_txt(session, base_url):
    parsed = urlparse(base_url)
    base   = f"{parsed.scheme}://{parsed.netloc}"
    locations = [
        f"{base}/.well-known/security.txt",
        f"{base}/security.txt"
    ]

    security_txt_info = {
        "found":          False,
        "url":            None,
        "content":        None,
        "has_contact":    False,
        "has_expires":    False,
        "has_encryption": False,
        "expired":        False
    }
    issues = []

    for loc in locations:
        try:
            async with session.get(loc, timeout=aiohttp.ClientTimeout(total=8), allow_redirects=True) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    if re.search(r"^Contact:", text, re.MULTILINE | re.IGNORECASE):
                        security_txt_info["found"]    = True
                        security_txt_info["url"]      = loc
                        security_txt_info["content"]  = text[:500]
                        security_txt_info["has_contact"] = True

                        expires_match = re.search(r"^Expires:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
                        if expires_match:
                            security_txt_info["has_expires"] = True
                            try:
                                expires_dt = datetime.fromisoformat(expires_match.group(1).strip().replace("Z", "+00:00"))
                                if expires_dt.replace(tzinfo=None) < datetime.now():
                                    security_txt_info["expired"] = True
                                    issues.append(make_issue("MEDIUM", "security.txt is expired", "An expired security.txt may mislead security researchers.", "Update the Expires field in your security.txt.", "A05:2021 Security Misconfiguration", "CWE-16"))
                            except Exception:
                                pass

                        if re.search(r"^Encryption:", text, re.MULTILINE | re.IGNORECASE):
                            security_txt_info["has_encryption"] = True

                        if not security_txt_info["has_expires"]:
                            issues.append(make_issue("LOW", "security.txt missing Expires field", "Cannot determine if security.txt is current.", "Add an Expires: field (RFC 3339 format) to security.txt.", "A05:2021 Security Misconfiguration", "CWE-16"))
                        break
        except Exception:
            continue

    if not security_txt_info["found"]:
        issues.append(make_issue("LOW", "No security.txt found", "Security researchers have no official channel to report vulnerabilities.", "Create a security.txt file at /.well-known/security.txt per RFC 9116.", "A05:2021 Security Misconfiguration", "CWE-16"))

    return security_txt_info, issues


# ============================================================
# ROBOTS.TXT ANALYSIS
# ============================================================
COMMON_CMS_PATHS = {
    "/wp-admin": "WordPress",
    "/wp-login": "WordPress",
    "/administrator": "Joomla",
    "/admin": "Generic",
}

async def analyze_robots_txt(session, base_url):
    parsed     = urlparse(base_url)
    robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"

    robots_info = {
        "found":            False,
        "url":              robots_url,
        "disallowed_paths": [],
        "sensitive_paths":  [],
        "common_cms_paths": [],
        "content":          None
    }
    issues = []

    SENSITIVE_PATTERNS = [
        r"/api", r"/login", r"/dashboard", r"/config",
        r"/backup", r"/\.git", r"/private", r"/internal", r"/secret",
        r"/staging", r"/dev", r"/test", r"/phpmyadmin",
        r"/\.env", r"/database", r"/sql", r"/upload", r"/files"
    ]

    try:
        async with session.get(robots_url, timeout=aiohttp.ClientTimeout(total=8)) as resp:
            if resp.status == 200:
                text = await resp.text()
                robots_info["found"]   = True
                robots_info["content"] = text[:1000]

                disallowed = re.findall(r"^Disallow:\s*(.+)$", text, re.MULTILINE | re.IGNORECASE)
                robots_info["disallowed_paths"] = [d.strip() for d in disallowed]

                sensitive_found = []
                common_cms_found = []
                for path in robots_info["disallowed_paths"]:
                    is_common_cms = False
                    for cms_path, cms_name in COMMON_CMS_PATHS.items():
                        if cms_path.lower() in path.lower():
                            common_cms_found.append(f"{path} ({cms_name})")
                            is_common_cms = True
                            break

                    if not is_common_cms:
                        for pattern in SENSITIVE_PATTERNS:
                            if re.search(pattern, path, re.IGNORECASE):
                                sensitive_found.append(path)
                                break

                robots_info["sensitive_paths"] = list(set(sensitive_found))
                robots_info["common_cms_paths"] = list(set(common_cms_found))

                if sensitive_found:
                    issues.append(make_issue(
                        "LOW",
                        f"robots.txt discloses {len(sensitive_found)} potentially sensitive path(s): {', '.join(sensitive_found[:5])}",
                        "Disallowed paths in robots.txt are publicly visible and may reveal internal structure.",
                        "Avoid listing sensitive paths in robots.txt; use authentication to protect them instead.",
                        "A01:2021 Broken Access Control",
                        "CWE-200"
                    ))

                if common_cms_found:
                    issues.append(make_issue(
                        "INFO",
                        f"Administrative path(s) disclosed in robots.txt: {', '.join(common_cms_found[:3])} (common for CMS sites)",
                        "These paths are normal for content management systems and are often protected by other means.",
                        "This is informational only. Ensure proper access controls are in place for these paths.",
                        "A01:2021 Broken Access Control",
                        "CWE-200"
                    ))
    except Exception:
        pass

    return robots_info, issues


# ============================================================
# SUBRESOURCE INTEGRITY CHECKS
# ============================================================
async def check_sri(session, url, html_content):
    sri_info = {
        "external_scripts": [],
        "external_styles":  [],
        "sri_coverage":     0.0
    }
    issues = []

    if not html_content:
        return sri_info, issues

    parsed_base = urlparse(url)
    base_host   = parsed_base.netloc

    try:
        soup = BeautifulSoup(html_content, "html.parser")
    except Exception:
        return sri_info, issues

    total_external = 0
    sri_covered    = 0

    for tag in soup.find_all("script", src=True):
        src = tag.get("src", "")
        if not src:
            continue
        if src.startswith("//"):
            src = "https:" + src
        if not src.startswith("http"):
            continue
        resource_host = urlparse(src).netloc
        if not resource_host or resource_host == base_host:
            continue

        total_external += 1
        has_integrity = bool(tag.get("integrity"))
        sri_info["external_scripts"].append({"src": src, "has_sri": has_integrity})

        if has_integrity:
            sri_covered += 1
        else:
            issues.append(make_issue(
                "MEDIUM",
                f"External script without SRI: {src[:80]}",
                "If the CDN is compromised, malicious code could be injected.",
                "Add integrity and crossorigin attributes to the script tag.",
                "A08:2021 Software and Data Integrity Failures",
                "CWE-353"
            ))

    sri_info["sri_coverage"] = round(
        (sri_covered / total_external * 100) if total_external > 0 else 100.0, 1
    )

    return sri_info, issues


# ============================================================
# JS LIBRARY FINGERPRINTING + CVE INTEGRATION
# ============================================================
def fingerprint_js_libraries(html_content):
    libraries = {}
    issues    = []

    if not html_content:
        return libraries, issues

    combined_lower = html_content.lower()
    all_sources = re.findall(r'<script[^>]*src=["\']([^"\']+)["\']', html_content, re.IGNORECASE)
    combined_text = html_content + "\n" + "\n".join(all_sources)

    for lib_info in JS_LIBRARY_PATTERNS:
        name        = lib_info["name"]
        pattern     = lib_info["pattern"]
        alt_pattern = lib_info.get("alt")

        version = None
        match   = re.search(pattern, combined_text, re.IGNORECASE)
        if match:
            version = match.group(1)
        elif alt_pattern:
            alt_match = re.search(alt_pattern, combined_text)
            if alt_match:
                version = alt_match.group(1)

        if version:
            vuln_list = []
            if name in JS_VULNERABILITY_DB:
                for vuln in JS_VULNERABILITY_DB[name]:
                    if version_lte(version, vuln["max_version"]):
                        vuln_list.append(vuln)
                        issues.append(make_issue(
                            vuln["severity"],
                            f"{name} v{version} is vulnerable: {vuln['cve']} — {vuln['desc']}",
                            f"Known vulnerability in {name} version {version}.",
                            f"Upgrade {name} to the latest version. See {vuln['cve']}.",
                            "A06:2021 Vulnerable and Outdated Components",
                            "CWE-1035"
                        ))

            libraries[name] = {"version": version, "vulnerabilities": vuln_list}

    return libraries, issues


# ============================================================
# DEPENDENCY VULNERABILITY SCANNING
# ============================================================
async def scan_dependencies(session, url, html_content):
    dep_info = {
        "exposed_manifests": [],
        "checked_urls":      []
    }
    issues = []

    parsed = urlparse(url)
    base   = f"{parsed.scheme}://{parsed.netloc}"

    manifest_paths = [
        "/package.json",
        "/bower.json",
        "/composer.json",
        "/Gemfile",
        "/requirements.txt",
        "/.npmrc",
        "/yarn.lock",
        "/Pipfile",
        "/composer.lock"
    ]

    homepage_hash = hashlib.sha256(html_content.encode(errors="ignore")).hexdigest()

    title_match    = re.search(r"<title>(.*?)</title>", html_content, re.IGNORECASE | re.DOTALL)
    homepage_title = title_match.group(1).strip() if title_match else ""

    EXPECTED_MIME = {
        ".json":  ["application/json", "text/plain"],
        ".txt":   ["text/plain"],
        ".lock":  ["text/plain"],
        ".npmrc": ["text/plain"],
        "Gemfile":["text/plain"]
    }

    SIGNATURES = {
        "/package.json":     ['"dependencies"', '"devDependencies"', '"scripts"'],
        "/composer.json":    ['"require"', '"autoload"'],
        "/requirements.txt": ["==", ">=", "flask", "django", "requests"],
        "/Gemfile":          ["gem ", "source ", "ruby "],
        "/.npmrc":           ["_authToken", "registry=", "@"]
    }

    for path in manifest_paths:
        check_url = base + path
        dep_info["checked_urls"].append(check_url)

        try:
            async with session.get(
                check_url,
                timeout=aiohttp.ClientTimeout(total=8),
                allow_redirects=True
            ) as resp:

                if resp.status != 200:
                    continue

                final_url = str(resp.url)
                if final_url.rstrip("/") == base.rstrip("/"):
                    continue

                text = await resp.text(errors="ignore")

                if len(text.strip()) < 10:
                    continue

                text_lower = text.lower()
                if "<html" in text_lower or "<!doctype" in text_lower:
                    continue

                response_hash = hashlib.sha256(text.encode(errors="ignore")).hexdigest()
                if response_hash == homepage_hash:
                    continue

                resp_title_match = re.search(r"<title>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
                if resp_title_match:
                    resp_title = resp_title_match.group(1).strip()
                    if homepage_title and resp_title == homepage_title:
                        continue

                content_type = resp.headers.get("Content-Type", "").lower()
                valid_mime   = False
                for key, allowed in EXPECTED_MIME.items():
                    if path.endswith(key) or key in path:
                        if any(m in content_type for m in allowed):
                            valid_mime = True
                if not valid_mime:
                    continue

                signatures = SIGNATURES.get(path, [])
                if not any(sig.lower() in text_lower for sig in signatures):
                    continue

                dep_info["exposed_manifests"].append({
                    "url":             check_url,
                    "content_preview": text[:200]
                })

                severity = "CRITICAL" if ".npmrc" in path else "HIGH"
                issues.append(make_issue(
                    severity,
                    f"Sensitive dependency file exposed: {path}",
                    "Dependency/configuration file is publicly accessible.",
                    f"Block public access to {path}.",
                    "A05:2021 Security Misconfiguration",
                    "CWE-200"
                ))

        except Exception:
            continue

    return dep_info, issues


# ============================================================
# COOKIE SECURITY ANALYSIS
# ============================================================
def analyze_cookies(cookie_headers):
    issues         = []
    cookie_details = []

    if not cookie_headers:
        return cookie_details, issues

    for header in cookie_headers:
        cookie = SimpleCookie()
        try:
            cookie.load(header)
        except Exception:
            continue

        for key, morsel in cookie.items():
            secure   = morsel.get('secure',   False)
            httponly = morsel.get('httponly',  False)
            samesite = morsel.get('samesite', '')

            cookie_info = {
                "name":     key,
                "secure":   secure,
                "httponly": httponly,
                "samesite": samesite,
                "value":    morsel.value
            }
            cookie_details.append(cookie_info)

            if not secure:
                issues.append(make_issue("HIGH",   f"Cookie '{key}' missing Secure flag",    "Cookie can be transmitted over unencrypted connections.", "Add the Secure flag to the cookie.", "A05:2021 Security Misconfiguration", "CWE-614"))
            if not httponly:
                issues.append(make_issue("HIGH",   f"Cookie '{key}' missing HttpOnly flag",  "Cookie accessible via JavaScript, increasing XSS risk.", "Add the HttpOnly flag to the cookie.", "A05:2021 Security Misconfiguration", "CWE-1004"))
            if not samesite:
                issues.append(make_issue("MEDIUM", f"Cookie '{key}' missing SameSite attribute", "Cookie may be sent with cross-site requests, increasing CSRF risk.", "Add SameSite=Lax or SameSite=Strict to the cookie.", "A05:2021 Security Misconfiguration", "CWE-1275"))
            elif samesite.lower() == "none" and not secure:
                issues.append(make_issue("HIGH",   f"Cookie '{key}' has SameSite=None without Secure flag", "SameSite=None requires the Secure flag.", "Add the Secure flag when using SameSite=None.", "A05:2021 Security Misconfiguration", "CWE-1275"))

    return cookie_details, issues


# ============================================================
# SCORE + GRADE SYSTEM
# ============================================================
def calculate_score(issues):
    score = 100
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for issue in issues:
        sev = issue.get("severity")
        if sev in severity_counts:
            severity_counts[sev] += 1

    score -= min(severity_counts["CRITICAL"] * 25, 50)
    score -= min(severity_counts["HIGH"]     * 10, 35)
    score -= min(severity_counts["MEDIUM"]   *  4, 20)
    score -= min(severity_counts["LOW"]      *  1,  5)
    return max(score, 0)


def calculate_grade(score):
    if score >= 90: return "A+"
    if score >= 80: return "A"
    if score >= 60: return "B"
    if score >= 40: return "C"
    return "F"


def calculate_highest_cvss(issues):
    CVSS_MAP = {"CRITICAL": 10.0, "HIGH": 8.0, "MEDIUM": 5.5, "LOW": 3.0}
    scores   = [CVSS_MAP.get(i["severity"], 0.0) for i in issues]
    return max(scores) if scores else 0.0


# ============================================================
# HTTPS REDIRECT CHECK
# ============================================================
async def check_https_redirect(session, url):
    try:
        http_url = url.replace("https://", "http://")
        async with session.get(http_url, timeout=aiohttp.ClientTimeout(total=10), allow_redirects=True) as response:
            return str(response.url).startswith("https://")
    except Exception:
        return False


# ============================================================
# MAIN SCANNER
# Async Gather Optimization
# All independent async checks run concurrently via asyncio.gather
# ============================================================
async def scan_target(session, url, semaphore):
    async with semaphore:
        if not url.startswith("http"):
            url = "https://" + url

        try:
            parsed_url = urlparse(url)
            hostname   = parsed_url.hostname
            if not hostname:
                return {"url": url, "error": "Invalid URL"}

            start_time = datetime.now()
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=15), allow_redirects=True) as response:
                headers      = response.headers
                end_time     = datetime.now()
                response_time = (end_time - start_time).total_seconds()
                html_content  = await response.text(errors="replace")
                status_code   = response.status
        except Exception as e:
            return {"url": url, "error": str(e)}

        all_issues        = []
        results           = []
        tls_info          = {}
        cookie_details    = []
        server_fingerprint = {}

        http_metadata = {
            "status_code":    response.status,
            "response_time":  round(response_time, 3),
            "redirect_count": len(response.history),
            "content_type":   headers.get('Content-Type', ''),
            "final_url":      str(response.url)
        }

        # Collect cookies for WAF detection
        cookie_headers = headers.getall('Set-Cookie', []) if hasattr(headers, 'getall') else []
        if not cookie_headers and hasattr(headers, 'getlist'):
            cookie_headers = headers.getlist('Set-Cookie') or []
        if not isinstance(cookie_headers, list):
            cookie_headers = [cookie_headers] if cookie_headers else []

        # --------------------------------------------------------
        # Async Gather Optimization
        # All independent async tasks run concurrently
        # --------------------------------------------------------
        (
            https_redirect,
            (h2_info, h2_issues),
            (security_txt_info, sec_txt_issues),
            (robots_info, robots_issues),
            (sri_info, sri_issues),
            (dep_info, dep_issues),
            (graphql_info, graphql_issues),   # NEW FEATURE 6
        ) = await asyncio.gather(
            check_https_redirect(session, url),
            analyze_http2(url),
            check_security_txt(session, url),
            analyze_robots_txt(session, url),
            check_sri(session, url, html_content),
            scan_dependencies(session, url, html_content),
            check_graphql(session, url),      # NEW FEATURE 6
        )

        if not https_redirect:
            all_issues.append(make_issue("HIGH", "No HTTP to HTTPS redirect", "Users may access the site over insecure HTTP.", "Redirect all HTTP requests to HTTPS.", "A02:2021 Cryptographic Failures", "CWE-319"))

        all_issues.extend(h2_issues)
        all_issues.extend(sec_txt_issues)
        all_issues.extend(robots_issues)
        all_issues.extend(sri_issues)
        all_issues.extend(dep_issues)
        all_issues.extend(graphql_issues)   # NEW FEATURE 6

        # TLS Analysis (synchronous — uses raw sockets)
        if hostname:
            tls_info, tls_issues = analyze_tls(hostname)
            all_issues.extend(tls_issues)

        # Cookie Analysis
        cookie_details, cookie_issues = analyze_cookies(cookie_headers)
        all_issues.extend(cookie_issues)

        # CORS Analysis
        cors_info, cors_issues = analyze_cors(headers)
        all_issues.extend(cors_issues)

        # JS Library Fingerprinting
        js_libraries, js_issues = fingerprint_js_libraries(html_content)
        all_issues.extend(js_issues)

        # WAF Detection
        waf_info, waf_issues = detect_waf(headers, cookie_headers, html_content, status_code)
        all_issues.extend(waf_issues)

        # DNS Security
        dns_info, dns_issues = check_dns_security(hostname) if hostname else ({}, [])
        all_issues.extend(dns_issues)

        # Secret Scanning
        secret_info, secret_issues = scan_secrets(html_content, url)
        all_issues.extend(secret_issues)

        # --------------------------------------------------------
        # Server Fingerprinting
        # --------------------------------------------------------
        html_lower = html_content.lower()

        server_header    = headers.get('Server', '')
        powered_by_header = headers.get('X-Powered-By', '')
        via_header       = headers.get('Via', '')

        web_server = "Unknown"
        if server_header:
            sl = server_header.lower()
            SERVER_SIGNATURES = {
                "nginx": "Nginx", "apache": "Apache HTTP Server", "httpd": "Apache HTTP Server",
                "litespeed": "LiteSpeed", "openlitespeed": "OpenLiteSpeed", "caddy": "Caddy",
                "envoy": "Envoy Proxy", "gunicorn": "Gunicorn", "uvicorn": "Uvicorn",
                "waitress": "Waitress", "tomcat": "Apache Tomcat", "jetty": "Jetty",
                "undertow": "Undertow", "wildfly": "WildFly", "glassfish": "GlassFish",
                "resin": "Resin", "lighttpd": "Lighttpd", "cherokee": "Cherokee",
                "tengine": "Tengine", "kestrel": "ASP.NET Kestrel", "webrick": "Ruby WEBrick",
                "thin": "Ruby Thin", "passenger": "Phusion Passenger",
                "iis": "Microsoft IIS", "microsoft-iis": "Microsoft IIS",
                "cloudflare": "Cloudflare Edge", "hcdn": "Hostinger CDN",
                "varnish": "Varnish Cache", "haproxy": "HAProxy",
                "fastly": "Fastly CDN", "akamai": "Akamai CDN", "sucuri": "Sucuri Firewall",
                "incapsula": "Imperva Incapsula", "imperva": "Imperva WAF",
                "bunnycdn": "BunnyCDN", "stackpath": "StackPath CDN",
                "azureedge": "Azure CDN", "edgecast": "EdgeCast CDN",
                "cachefly": "CacheFly CDN", "aws": "Amazon Web Services",
                "amazon": "Amazon Web Services", "gws": "Google Web Server",
                "google": "Google Cloud", "ovh": "OVH Hosting",
                "digitalocean": "DigitalOcean", "heroku": "Heroku",
                "vercel": "Vercel", "netlify": "Netlify", "render": "Render Hosting",
                "fly.io": "Fly.io", "mod_security": "ModSecurity WAF",
                "modsecurity": "ModSecurity WAF", "wordfence": "Wordfence WAF",
                "f5": "F5 BIG-IP", "fortigate": "FortiGate Firewall",
                "barracuda": "Barracuda WAF"
            }
            for sig, name in SERVER_SIGNATURES.items():
                if sig in sl:
                    web_server = name
                    break

        language = "Unknown"
        if powered_by_header:
            pl = powered_by_header.lower()
            if "php"     in pl: language = "PHP"
            elif "asp.net" in pl: language = "ASP.NET"
            elif "express" in pl: language = "Node.js"
            elif "django"  in pl: language = "Python/Django"
            elif "laravel" in pl: language = "PHP/Laravel"
            elif "rails"   in pl: language = "Ruby/Rails"

        cdn = "Unknown"
        cf_ray            = headers.get('CF-RAY', '')
        via_header_lower  = via_header.lower() if via_header else ''
        server_lower      = server_header.lower()
        if cf_ray or 'cloudflare' in server_lower or 'cloudflare' in via_header_lower:
            cdn = 'Cloudflare'
        elif 'fastly'   in via_header_lower or 'fastly'    in server_lower: cdn = 'Fastly'
        elif 'akamai'   in via_header_lower or 'akamai'    in server_lower: cdn = 'Akamai'
        elif 'azure'    in via_header_lower or 'azureedge' in server_lower: cdn = 'Azure'
        elif 'google'   in via_header_lower or 'gws'       in server_lower: cdn = 'Google Cloud'
        elif 'hcdn'     in server_lower:                                      cdn = 'Hostinger CDN'

        framework_scores = {}

        # Initialize scores
        for fw in FRAMEWORK_SIGNATURES:
            framework_scores[fw] = 0

        # HTML signatures
        for fw, signatures in FRAMEWORK_SIGNATURES.items():
            for sig in signatures:
                if sig.lower() in html_lower:
                    framework_scores[fw] += 1

        # Cookie matches (more reliable)
        cookie_text = " ".join(cookie_headers).lower()
        for cookie_key, fw_name in COOKIE_FRAMEWORK_MAP.items():
            if cookie_key.lower() in cookie_text:
                framework_scores[fw_name] += 5

        # X-Powered-By matches (very reliable)
        powered_lower = powered_by_header.lower()
        for kw, fw_name in POWERED_BY_FRAMEWORK_MAP.items():
            if kw in powered_lower:
                framework_scores[fw_name] += 4

        # Pick best match
        best_framework = max(framework_scores, key=framework_scores.get)

        if framework_scores[best_framework] >= 2:
            framework = best_framework
        else:
            framework = "Unknown"

        server_fingerprint = {
            "web_server":   web_server,
            "language":     language,
            "framework":    framework,
            "cdn":          cdn,
            "server_header": server_header,
            "powered_by":   powered_by_header,
            "via":          via_header
        }

        # Security Header Analysis
        for header_name, info in HEADERS.items():
            value  = headers.get(header_name)
            issues_list = []

            if value:
                if header_name == "Content-Security-Policy":
                    issues_list = analyze_csp(value)
                elif header_name == "Strict-Transport-Security":
                    issues_list = analyze_hsts(value)
                elif header_name == "Referrer-Policy":
                    issues_list = analyze_referrer_policy(value)
                elif header_name == "Permissions-Policy":
                    issues_list = analyze_permissions_policy(value)
                elif header_name == "X-XSS-Protection":
                    issues_list = [make_issue("LOW", "Deprecated header", "Modern browsers ignore this header.", "Rely on Content-Security-Policy instead.", "A05:2021 Security Misconfiguration", "CWE-16")]

                status = "OK" if not issues_list else "WEAK"
            else:
                issues_list = [make_issue("MEDIUM", "Header missing", info["impact"], f"Add the `{header_name}` header.", "A05:2021 Security Misconfiguration", "CWE-16")]
                status = "MISSING"

            all_issues.extend(issues_list)
            results.append({
                "header": header_name,
                "status": status,
                "value":  value or "",
                "issues": issues_list,
                "desc":   info["desc"]
            })

        leaks = {}
        if "Server"      in headers: leaks["Server"]      = headers["Server"]
        if "X-Powered-By" in headers: leaks["X-Powered-By"] = headers["X-Powered-By"]

        score = calculate_score(all_issues)

        return {
            "url":               url,
            "score":             score,
            "grade":             calculate_grade(score),
            "results":           results,
            "issues":            all_issues,
            "leaks":             leaks,
            "https":             https_redirect,
            "tls_info":          tls_info,
            "h2_info":           h2_info,
            "cors_info":         cors_info,
            "security_txt_info": security_txt_info,
            "robots_info":       robots_info,
            "sri_info":          sri_info,
            "js_libraries":      js_libraries,
            "dep_info":          dep_info,
            "cookie_details":    cookie_details,
            "server_fingerprint": server_fingerprint,
            "http_metadata":     http_metadata,
            # NEW FEATURES
            "waf_info":          waf_info,
            "dns_info":          dns_info,
            "secret_info":       secret_info,
            "graphql_info":      graphql_info,
        }


# ============================================================
# HELPER FUNCTIONS
# ============================================================
def count_cookies_with_issues(cookies):
    count = 0
    for c in cookies:
        if not c['secure'] or not c['httponly'] or not c['samesite']:
            count += 1
        elif c['samesite'].lower() == 'none' and not c['secure']:
            count += 1
    return count


def count_high_risk(issues):
    return sum(1 for i in issues if i['severity'] in ['HIGH', 'CRITICAL'])


# ============================================================
# CLI OUTPUT
# ============================================================
def print_result(data):
    if "error" in data:
        console.print(f"[red]{data['url']} → {data['error']}[/red]")
        return

    header = Text()
    header.append(f"{data['url']}\n", style="bold cyan")
    header.append(f"Grade: {data['grade']} | Score: {data['score']}\n")
    header.append(f"HTTPS Redirect: {'YES' if data['https'] else 'NO'}")
    console.print(Panel(header))

    console.print("\n[bold]Executive Summary[/bold]")
    tls_status     = data['tls_info'].get('status', 'Unknown')
    cert_expires   = data['tls_info'].get('expires', 'Unknown')
    days_remaining = data['tls_info'].get('days_remaining', 'Unknown')
    cert_expires_info = f"{cert_expires} ({days_remaining} days)" if days_remaining != 'Unknown' else cert_expires
    cookies_with_issues = count_cookies_with_issues(data['cookie_details'])
    high_risk_count     = count_high_risk(data['issues'])
    highest_cvss        = calculate_highest_cvss(data['issues'])

    console.print(f"Overall Grade: {data['grade']}")
    console.print(f"Score: {data['score']}/100")
    console.print(f"TLS Status: {tls_status}")
    console.print(f"Certificate Expires In: {cert_expires_info}")
    console.print(f"Cookies With Issues: {cookies_with_issues}")
    console.print(f"High Risk Findings: {high_risk_count}")
    console.print(f"Highest CVSS Score: {highest_cvss:.1f}")

    # NEW FEATURE 1: WAF Detection output
    console.print("\n[bold]WAF Detection[/bold]")
    waf = data.get('waf_info', {})
    if waf.get("detected"):
        console.print(f"[green]WAF Detected: {waf['name']} (Confidence: {waf['confidence']})[/green]")
        for ev in waf.get("evidence", []):
            console.print(f"  Evidence: {ev}")
    else:
        console.print(f"[yellow]WAF: {waf.get('name', 'None detected')}[/yellow]")

    # NEW FEATURE 3: DNS Security output
    console.print("\n[bold]DNS Security[/bold]")
    dns = data.get('dns_info', {})
    if dns.get("error"):
        console.print(f"[yellow]{dns['error']}[/yellow]")
    else:
        spf = dns.get("spf", {})
        dmarc = dns.get("dmarc", {})
        caa = dns.get("caa", {})
        dnssec = dns.get("dnssec", {})

        spf_status = "[green]FOUND[/green]" if spf.get("found") else "[red]MISSING[/red]"
        spf_valid  = "[green]VALID[/green]" if spf.get("valid") else "[yellow]WEAK[/yellow]" if spf.get("found") else ""
        console.print(f"SPF: {spf_status} {spf_valid}")
        if spf.get("record"):
            console.print(f"  Record: {spf['record'][:80]}")

        dmarc_status  = "[green]FOUND[/green]" if dmarc.get("found") else "[red]MISSING[/red]"
        dmarc_policy  = f"(policy={dmarc['policy']})" if dmarc.get("policy") else ""
        console.print(f"DMARC: {dmarc_status} {dmarc_policy}")
        if dmarc.get("record"):
            console.print(f"  Record: {dmarc['record'][:80]}")

        caa_status = "[green]FOUND[/green]" if caa.get("found") else "[yellow]MISSING[/yellow]"
        console.print(f"CAA: {caa_status}")
        for rec in caa.get("records", [])[:3]:
            console.print(f"  {rec}")

        dnssec_status = "[green]ENABLED[/green]" if dnssec.get("enabled") else "[yellow]NOT DETECTED[/yellow]"
        console.print(f"DNSSEC: {dnssec_status}")

    # Secret Scanning output
    console.print("\n[bold]Secret Scanning[/bold]")
    secrets = data.get('secret_info', {})
    scanned_kb = secrets.get("scanned_bytes", 0) // 1024
    console.print(f"Scanned: {scanned_kb} KB of page source")
    if secrets.get("secrets_found"):
        console.print(f"[bold red]⚠ {secrets['total_count']} secret(s) found in page source![/bold red]")
        sec_table = Table(show_header=True, header_style="bold red")
        sec_table.add_column("Type")
        sec_table.add_column("Severity")
        sec_table.add_column("Masked Value")
        sec_table.add_column("Context")
        for s in secrets["secrets_found"]:
            sev_color = {"CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow"}.get(s['severity'], "white")
            sec_table.add_row(
                s['type'],
                f"[{sev_color}]{s['severity']}[/{sev_color}]",
                s['masked_value'],
                s['context'][:80]
            )
        console.print(sec_table)
    else:
        console.print("[green]No secrets found in page source.[/green]")

    # GraphQL output
    console.print("\n[bold]GraphQL Security[/bold]")
    gql = data.get('graphql_info', {})
    if gql.get("found"):
        console.print(f"[yellow]GraphQL endpoint found: {gql['endpoint']}[/yellow]")
        console.print(f"  Introspection: {'[red]ENABLED[/red]' if gql['introspection_enabled'] else '[green]DISABLED[/green]'}")
        console.print(f"  Batching: {'[yellow]ENABLED[/yellow]' if gql['batching_enabled'] else '[green]DISABLED[/green]'}")
        console.print(f"  Depth Limiting: {'[green]YES[/green]' if gql['depth_limiting'] else '[red]NO[/red]'}")
        console.print(f"  Complexity Limiting: {'[green]YES[/green]' if gql['complexity_limiting'] else '[red]NO[/red]'}")
        console.print(f"  Playground Exposed: {'[red]YES[/red]' if gql['playground_exposed'] else '[green]NO[/green]'}")
        if gql.get("schema_types"):
            console.print(f"  Schema Types: {', '.join(gql['schema_types'][:10])}")
    else:
        console.print("[dim]No GraphQL endpoint detected.[/dim]")

    console.print("\n[bold]HTTP Metadata[/bold]")
    meta = data['http_metadata']
    console.print(f"Status Code: {meta['status_code']}")
    console.print(f"Response Time: {meta['response_time']}s")
    console.print(f"Redirect Count: {meta['redirect_count']}")
    console.print(f"Content-Type: {meta['content_type']}")
    console.print(f"Final URL: {meta['final_url']}")

    console.print("\n[bold]HTTP/2 Analysis[/bold]")
    h2 = data['h2_info']
    console.print(f"Protocol: {h2.get('protocol', 'Unknown')}")
    supported = h2.get('supported')
    if supported is None:
        h2_display = "UNKNOWN (detection failed)"
    else:
        h2_display = "YES" if supported else "NO"
    console.print(f"HTTP/2 Supported: {h2_display}")
    console.print(f"HTTP/3 Hint (Alt-Svc): {'YES' if h2.get('http3_hint') else 'NO'}")
    if h2.get('alt_svc'):
        console.print(f"Alt-Svc: {h2['alt_svc']}")

    console.print("\n[bold]TLS Analysis[/bold]")
    tls = data['tls_info']
    for key, value in tls.items():
        if key != 'status':
            console.print(f"{key.replace('_', ' ').title()}: {value}")

    console.print("\n[bold]CORS Analysis[/bold]")
    cors        = data['cors_info']
    cors_status = cors.get('status', 'NOT_CONFIGURED')
    console.print(f"Status: {cors_status}")
    if cors_status == "CONFIGURED":
        console.print(f"Access-Control-Allow-Origin: {cors.get('acao', '')}")
        console.print(f"Access-Control-Allow-Credentials: {cors.get('acac', '')}")
        console.print(f"Access-Control-Allow-Methods: {cors.get('acam', '')}")
        console.print(f"Vary: {cors.get('vary', '')}")
    cors_issues = [i for i in data['issues'] if 'CORS' in i['message']]
    if cors_issues:
        console.print("[bold red]CORS Issues:[/bold red]")
        for issue in cors_issues:
            console.print(f"  [{issue['severity']}] {issue['message']}")

    console.print("\n[bold]Security.txt[/bold]")
    sec = data['security_txt_info']
    console.print(f"Found: {'YES' if sec['found'] else 'NO'}")
    if sec['found']:
        console.print(f"URL: {sec['url']}")
        console.print(f"Has Contact: {'YES' if sec['has_contact'] else 'NO'}")
        console.print(f"Has Expires: {'YES' if sec['has_expires'] else 'NO'}")
        console.print(f"Has Encryption: {'YES' if sec['has_encryption'] else 'NO'}")
        console.print(f"Expired: {'YES' if sec['expired'] else 'NO'}")

    console.print("\n[bold]robots.txt Analysis[/bold]")
    robots = data['robots_info']
    console.print(f"Found: {'YES' if robots['found'] else 'NO'}")
    if robots['found']:
        console.print(f"Disallowed Paths: {len(robots['disallowed_paths'])}")
        if robots['sensitive_paths']:
            console.print(f"[yellow]Sensitive Paths Disclosed: {', '.join(robots['sensitive_paths'][:5])}[/yellow]")
        if robots.get('common_cms_paths'):
            console.print(f"[dim]Common CMS Admin Paths: {', '.join(robots['common_cms_paths'][:3])} (informational)[/dim]")

    console.print("\n[bold]Subresource Integrity (SRI)[/bold]")
    sri = data['sri_info']
    console.print(f"External Scripts Found: {len(sri.get('external_scripts', []))}")
    console.print(f"SRI Coverage: {sri.get('sri_coverage', 100.0)}%")
    sri_issues = [i for i in data['issues'] if 'SRI' in i['message'] or 'script without SRI' in i['message']]
    if sri_issues:
        console.print("[bold red]SRI Issues:[/bold red]")
        for issue in sri_issues:
            console.print(f"  [{issue['severity']}] {issue['message']}")

    console.print("\n[bold]JS Library Fingerprinting & CVE Analysis[/bold]")
    libs = data['js_libraries']
    if not libs:
        console.print("No known JS libraries detected.")
    else:
        lib_table = Table(show_header=True, header_style="bold")
        lib_table.add_column("Library")
        lib_table.add_column("Version")
        lib_table.add_column("Vulnerabilities")
        for lib_name, lib_data in libs.items():
            vuln_count = len(lib_data['vulnerabilities'])
            vuln_text  = f"[red]{vuln_count} CVE(s)[/red]" if vuln_count else "[green]None known[/green]"
            lib_table.add_row(lib_name, lib_data['version'], vuln_text)
        console.print(lib_table)

        cve_issues = [i for i in data['issues'] if 'CVE-' in i['message'] or 'vulnerable' in i['message'].lower()]
        if cve_issues:
            console.print("[bold red]CVE Findings:[/bold red]")
            for issue in cve_issues:
                console.print(f"  [{issue['severity']}] {issue['message']}")

    console.print("\n[bold]Dependency Scanning[/bold]")
    dep = data['dep_info']
    if dep['exposed_manifests']:
        console.print(f"[bold red]EXPOSED MANIFESTS ({len(dep['exposed_manifests'])}):[/bold red]")
        for manifest in dep['exposed_manifests']:
            console.print(f"  [red]⚠ {manifest['url']}[/red]")
    else:
        console.print("[green]No exposed dependency manifests found.[/green]")

    console.print("\n[bold]Cookie Analysis[/bold]")
    if not data['cookie_details']:
        console.print("No cookies found.")
    else:
        cookie_table = Table(show_header=True, header_style="bold")
        cookie_table.add_column("Cookie Name")
        cookie_table.add_column("Secure")
        cookie_table.add_column("HttpOnly")
        cookie_table.add_column("SameSite")
        cookie_table.add_column("Value")
        for cookie in data['cookie_details']:
            cookie_table.add_row(
                cookie['name'],
                "YES" if cookie['secure'] else "[red]NO[/red]",
                "YES" if cookie['httponly'] else "[red]NO[/red]",
                cookie['samesite'] or "[red]MISSING[/red]",
                cookie['value'][:50] + ("..." if len(cookie['value']) > 50 else "")
            )
        console.print(cookie_table)

    console.print("\n[bold]Server Fingerprint[/bold]")
    fp = data['server_fingerprint']
    for key, val in fp.items():
        console.print(f"{key.replace('_', ' ').title()}: {val or 'Not present'}")

    console.print("\n[bold]Security Headers[/bold]")
    table = Table(show_lines=True)
    table.add_column("Header",  style="cyan")
    table.add_column("Status")
    table.add_column("Details")

    for result in data["results"]:
        if result["status"] == "OK":
            status = "[green]OK[/green]"
            detail = f"{result['desc']}\nValue: {result['value']}"
        else:
            status = "[red]ISSUE[/red]"
            detail_parts = []
            for issue in result["issues"]:
                detail_parts.append(
                    f"[{issue['severity']}] {issue['message']}\n"
                    f"Impact: {issue['impact']}\n"
                    f"Fix: {issue['recommendation']}"
                )
            detail = "\n\n".join(detail_parts)
        table.add_row(result["header"], status, detail)
    console.print(table)

    if data["leaks"]:
        console.print("\n[bold red]Server Leaks:[/bold red]")
        for key, value in data["leaks"].items():
            console.print(f"  {key}: {value}")

    console.print("\n[bold]Consolidated Recommendations[/bold]")
    if data['issues']:
        seen = set()
        for issue in sorted(data['issues'], key=lambda x: list(SEVERITY_PENALTY.keys()).index(x['severity']) if x['severity'] in SEVERITY_PENALTY else 99):
            rec = issue['recommendation']
            if rec not in seen:
                seen.add(rec)
                sev_color = {"CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "dim"}.get(issue['severity'], "white")
                console.print(f"[{sev_color}][{issue['severity']}][/{sev_color}] {rec}")
    else:
        console.print("[green]No recommendations — excellent security![/green]")


# ============================================================
# HTML REPORT
# ============================================================
def generate_html_report(results):
    os.makedirs("reports", exist_ok=True)
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    scan_dir  = os.path.join("reports", f"scan_{timestamp}")
    os.makedirs(scan_dir, exist_ok=True)
    report_path = os.path.join(scan_dir, "report.html")

    html = ["""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Security Header Analyzer Report</title>
<style>
body { font-family: 'Segoe UI', Arial, sans-serif; margin: 0; padding: 20px; background: #0d1117; color: #c9d1d9; }
h1 { color: #58a6ff; border-bottom: 1px solid #30363d; padding-bottom: 10px; }
h2 { color: #79c0ff; margin-top: 30px; }
h3 { color: #d2a8ff; }
table { border-collapse: collapse; width: 100%; margin: 10px 0 20px 0; }
th { background: #21262d; color: #79c0ff; padding: 8px; text-align: left; border: 1px solid #30363d; }
td { padding: 8px; border: 1px solid #30363d; vertical-align: top; }
tr:nth-child(even) { background: #161b22; }
.ok { color: #3fb950; font-weight: bold; }
.issue { color: #f85149; font-weight: bold; }
.warn { color: #d29922; font-weight: bold; }
.grade { font-size: 48px; font-weight: bold; color: #58a6ff; }
.score-box { background: #21262d; border-radius: 8px; padding: 15px; display: inline-block; margin: 10px; }
.severity-CRITICAL { color: #ff7b72; font-weight: bold; }
.severity-HIGH { color: #f85149; }
.severity-MEDIUM { color: #d29922; }
.severity-LOW { color: #8b949e; }
.severity-INFO { color: #58a6ff; }
.tag { background: #21262d; border-radius: 4px; padding: 2px 6px; font-size: 12px; margin: 2px; display: inline-block; }
hr { border-color: #30363d; }
pre { background: #161b22; padding: 10px; border-radius: 6px; overflow-x: auto; font-size: 12px; }
.vuln-badge { background: #3d1a1a; color: #f85149; border-radius: 4px; padding: 2px 8px; font-size: 12px; }
.safe-badge { background: #1a3d2a; color: #3fb950; border-radius: 4px; padding: 2px 8px; font-size: 12px; }
.waf-badge { background: #1a2d3d; color: #58a6ff; border-radius: 4px; padding: 4px 12px; font-size: 14px; font-weight: bold; }
.secret-badge { background: #3d1a1a; color: #ff7b72; border-radius: 4px; padding: 4px 12px; font-size: 12px; }
.dns-ok { color: #3fb950; }
.dns-warn { color: #d29922; }
.dns-fail { color: #f85149; }
</style>
</head>
<body>
<h1>🔒 Security Header Analyzer Report</h1>"""]

    for site in results:
        if "error" in site:
            html.append(f"<h2>{escape(site['url'])} — ERROR: {escape(site['error'])}</h2><hr>")
            continue

        html.append(f"<h2>🌐 {escape(site['url'])}</h2>")
        html.append("<div>")
        html.append(f'<div class="score-box"><div class="grade">{site["grade"]}</div><div>Grade</div></div>')
        html.append(f'<div class="score-box"><div class="grade" style="font-size:36px">{site["score"]}/100</div><div>Score</div></div>')
        html.append(f'<div class="score-box"><div class="grade" style="font-size:24px">{calculate_highest_cvss(site["issues"]):.1f}</div><div>Highest CVSS</div></div>')
        html.append("</div>")

        # ---- WAF Detection ----
        waf = site.get('waf_info', {})
        html.append("<h3>🛡️ WAF Detection</h3>")
        if waf.get("detected"):
            html.append(f'<p><span class="waf-badge">✅ {escape(waf["name"])}</span> &nbsp; Confidence: <b>{escape(waf["confidence"])}</b></p>')
            html.append("<ul>")
            for ev in waf.get("evidence", []):
                html.append(f"<li>{escape(ev)}</li>")
            html.append("</ul>")
        else:
            html.append('<p class="severity-MEDIUM">⚠️ No WAF detected — site may be unprotected.</p>')

        # ---- DNS Security ----
        dns = site.get('dns_info', {})
        html.append("<h3>🔍 DNS Security</h3>")
        if dns.get("error"):
            html.append(f'<p class="severity-LOW">{escape(dns["error"])}</p>')
        else:
            spf   = dns.get("spf", {})
            dmarc = dns.get("dmarc", {})
            caa   = dns.get("caa", {})
            dnssec = dns.get("dnssec", {})

            html.append("<table><tr><th>Record</th><th>Status</th><th>Details</th></tr>")
            html.append(f'<tr><td><b>SPF</b></td>'
                        f'<td>{"<span class=\"dns-ok\">✅ Found</span>" if spf.get("found") else "<span class=\"dns-fail\">❌ Missing</span>"}</td>'
                        f'<td>{escape(spf.get("record","") or ", ".join(spf.get("issues_detail",[])))}</td></tr>')
            html.append(f'<tr><td><b>DMARC</b></td>'
                        f'<td>{"<span class=\"dns-ok\">✅ Found</span>" if dmarc.get("found") else "<span class=\"dns-fail\">❌ Missing</span>"}</td>'
                        f'<td>policy={escape(dmarc.get("policy","") or "N/A")}<br>{escape(dmarc.get("record","")[:80])}</td></tr>')
            html.append(f'<tr><td><b>CAA</b></td>'
                        f'<td>{"<span class=\"dns-ok\">✅ Found</span>" if caa.get("found") else "<span class=\"dns-warn\">⚠️ Missing</span>"}</td>'
                        f'<td>{escape(", ".join(caa.get("records",[])))}</td></tr>')
            html.append(f'<tr><td><b>DNSSEC</b></td>'
                        f'<td>{"<span class=\"dns-ok\">✅ Enabled</span>" if dnssec.get("enabled") else "<span class=\"dns-warn\">⚠️ Not detected</span>"}</td>'
                        f'<td></td></tr>')
            html.append("</table>")

        # ---- Secret Scanning ----
        secrets = site.get('secret_info', {})
        html.append("<h3>🔑 Secret Scanning</h3>")
        html.append(f"<p>Scanned: {secrets.get('scanned_bytes',0)//1024} KB of page source</p>")
        if secrets.get("secrets_found"):
            html.append(f'<p class="severity-CRITICAL">⚠️ {secrets["total_count"]} secret(s) found in page source!</p>')
            html.append("<table><tr><th>Type</th><th>Severity</th><th>Masked Value</th><th>Context</th></tr>")
            for s in secrets["secrets_found"]:
                html.append(f'<tr><td>{escape(s["type"])}</td>'
                            f'<td><span class="severity-{s["severity"]}">{s["severity"]}</span></td>'
                            f'<td><code>{escape(s["masked_value"])}</code></td>'
                            f'<td><small>{escape(s["context"][:120])}</small></td></tr>')
            html.append("</table>")
        else:
            html.append('<p class="ok">✅ No secrets found in page source.</p>')

        # ---- GraphQL Security ----
        gql = site.get('graphql_info', {})
        html.append("<h3>⚡ GraphQL Security</h3>")
        if gql.get("found"):
            html.append(f'<p>Endpoint: <code>{escape(gql["endpoint"])}</code></p>')
            html.append("<table><tr><th>Check</th><th>Status</th></tr>")
            checks = [
                ("Introspection Enabled", gql.get("introspection_enabled"), True),
                ("Batching Enabled",      gql.get("batching_enabled"),      True),
                ("Depth Limiting",        gql.get("depth_limiting"),        False),
                ("Complexity Limiting",   gql.get("complexity_limiting"),   False),
                ("Playground Exposed",    gql.get("playground_exposed"),    True),
            ]
            for label, val, bad_if_true in checks:
                is_bad = val if bad_if_true else not val
                status = f'<span class="{"severity-HIGH" if is_bad else "ok"}">{"❌" if is_bad else "✅"} {"YES" if val else "NO"}</span>'
                html.append(f"<tr><td>{escape(label)}</td><td>{status}</td></tr>")
            html.append("</table>")
            if gql.get("schema_types"):
                html.append(f'<p>Exposed Types: {escape(", ".join(gql["schema_types"][:15]))}</p>')
        else:
            html.append("<p>No GraphQL endpoint detected.</p>")

        html.append("<h3>Executive Summary</h3><table>")
        html.append("<tr><th>Metric</th><th>Value</th></tr>")
        tls_status     = site['tls_info'].get('status', 'Unknown')
        cert_expires   = site['tls_info'].get('expires', 'Unknown')
        days_remaining = site['tls_info'].get('days_remaining', 'Unknown')
        cert_info      = f"{cert_expires} ({days_remaining} days)" if days_remaining != 'Unknown' else cert_expires
        rows = [
            ("HTTPS Redirect",   "✅ YES" if site['https'] else "❌ NO"),
            ("TLS Status",       tls_status),
            ("Certificate Expires", cert_info),
            ("TLS Version",      site['tls_info'].get('tls_version', 'Unknown')),
            ("Cipher Suite",     site['tls_info'].get('cipher_suite', 'Unknown')),
            ("Key Exchange",     site['tls_info'].get('key_exchange', 'Unknown')),
            ("HTTP Protocol",    site['h2_info'].get('protocol', 'Unknown')),
            ("HTTP/2 Supported", "✅ YES" if site['h2_info'].get('supported') else "❌ NO"),
            ("HTTP/3 Hint",      "✅ YES" if site['h2_info'].get('http3_hint') else "NO"),
            ("WAF",              site.get('waf_info', {}).get('name', 'Unknown')),
            ("Secrets Found",    str(site.get('secret_info', {}).get('total_count', 0))),
            ("GraphQL Endpoint", site.get('graphql_info', {}).get('endpoint') or "Not found"),
            ("Cookies With Issues", str(count_cookies_with_issues(site['cookie_details']))),
            ("High Risk Findings",  str(count_high_risk(site['issues']))),
        ]
        for label, val in rows:
            html.append(f"<tr><td><b>{escape(label)}</b></td><td>{escape(str(val))}</td></tr>")
        html.append("</table>")

        html.append("<h3>CORS Analysis</h3>")
        cors = site['cors_info']
        html.append(f"<p><b>Status:</b> {escape(cors.get('status', 'NOT_CONFIGURED'))}</p>")
        if cors.get('status') == "CONFIGURED":
            html.append("<table><tr><th>Header</th><th>Value</th></tr>")
            for k, v in [("Access-Control-Allow-Origin", cors.get('acao','')), ("Access-Control-Allow-Credentials", cors.get('acac','')), ("Access-Control-Allow-Methods", cors.get('acam','')), ("Vary", cors.get('vary',''))]:
                html.append(f"<tr><td>{escape(k)}</td><td>{escape(v)}</td></tr>")
            html.append("</table>")
        for issue in [i for i in site['issues'] if 'CORS' in i['message']]:
            html.append(f'<p class="severity-{issue["severity"]}">[{issue["severity"]}] {escape(issue["message"])}</p>')

        sec = site['security_txt_info']
        html.append("<h3>Security.txt</h3>")
        html.append(f"<p><b>Found:</b> {'✅ YES at ' + escape(sec['url']) if sec['found'] else '❌ NO'}</p>")
        if sec['found']:
            html.append(f"<p>Contact: {'✅' if sec['has_contact'] else '❌'} | Expires: {'✅' if sec['has_expires'] else '❌'} | Encryption: {'✅' if sec['has_encryption'] else '❌'} | Expired: {'⚠️ YES' if sec['expired'] else '✅ NO'}</p>")

        robots = site['robots_info']
        html.append("<h3>robots.txt Analysis</h3>")
        html.append(f"<p><b>Found:</b> {'✅ YES' if robots['found'] else '❌ NO'}</p>")
        if robots['sensitive_paths']:
            html.append(f"<p class='severity-LOW'>⚠️ Sensitive paths disclosed: {escape(', '.join(robots['sensitive_paths'][:10]))}</p>")

        sri = site['sri_info']
        html.append("<h3>Subresource Integrity (SRI)</h3>")
        html.append(f"<p>External Scripts: {len(sri.get('external_scripts',[]))} | SRI Coverage: {sri.get('sri_coverage',100)}%</p>")
        for script in sri.get('external_scripts', []):
            icon = "✅" if script.get('has_sri') else "❌"
            html.append(f"<p>{icon} {escape(script['src'][:100])}</p>")

        libs = site['js_libraries']
        html.append("<h3>JS Library Fingerprinting & CVE Analysis</h3>")
        if libs:
            html.append("<table><tr><th>Library</th><th>Version</th><th>CVEs</th></tr>")
            for name, info in libs.items():
                vuln_count = len(info['vulnerabilities'])
                badge = f'<span class="vuln-badge">{vuln_count} CVE(s)</span>' if vuln_count else '<span class="safe-badge">Clean</span>'
                html.append(f"<tr><td>{escape(name)}</td><td>{escape(info['version'])}</td><td>{badge}</td></tr>")
                for v in info['vulnerabilities']:
                    html.append(f"<tr><td colspan='3' style='padding-left:20px;'><span class='severity-{v['severity']}'>[{v['severity']}] {escape(v['cve'])}: {escape(v['desc'])}</span></td></tr>")
            html.append("</table>")
        else:
            html.append("<p>No known JS libraries detected in HTML source.</p>")

        dep = site['dep_info']
        html.append("<h3>Dependency Scanning</h3>")
        if dep['exposed_manifests']:
            html.append(f"<p class='severity-HIGH'>⚠️ {len(dep['exposed_manifests'])} exposed manifest(s) found!</p>")
            for m in dep['exposed_manifests']:
                html.append(f"<p>🔴 <a href='{escape(m['url'])}' style='color:#f85149'>{escape(m['url'])}</a></p>")
                html.append(f"<pre>{escape(m['content_preview'])}</pre>")
        else:
            html.append("<p>✅ No exposed dependency manifests found.</p>")

        html.append("<h3>Cookie Analysis</h3>")
        if site['cookie_details']:
            html.append("<table><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Value</th></tr>")
            for c in site['cookie_details']:
                html.append(f"<tr><td>{escape(c['name'])}</td>"
                            f"<td>{'✅' if c['secure'] else '❌'}</td>"
                            f"<td>{'✅' if c['httponly'] else '❌'}</td>"
                            f"<td>{escape(c['samesite'] or 'MISSING')}</td>"
                            f"<td>{escape(c['value'][:50])}{'...' if len(c['value'])>50 else ''}</td></tr>")
            html.append("</table>")
        else:
            html.append("<p>No cookies found.</p>")

        html.append("<h3>Security Headers</h3>")
        html.append("<table><tr><th>Header</th><th>Status</th><th>Details</th></tr>")
        for result in site["results"]:
            status_html = '<span class="ok">✅ OK</span>' if result["status"] == "OK" else '<span class="issue">❌ ISSUE</span>'
            if result["status"] == "OK":
                detail = f"{escape(result['desc'])}<br><small>Value: {escape(result['value'][:100])}</small>"
            else:
                parts = []
                for issue in result["issues"]:
                    parts.append(f'<span class="severity-{issue["severity"]}">[{issue["severity"]}] {escape(issue["message"])}</span><br>'
                                 f'Impact: {escape(issue["impact"])}<br>'
                                 f'Fix: {escape(issue["recommendation"])}<br>'
                                 f'<small>OWASP: {escape(issue["owasp"])} | CWE: {escape(issue["cwe"])}</small>')
                detail = "<br><br>".join(parts)
            html.append(f"<tr><td><b>{escape(result['header'])}</b></td><td>{status_html}</td><td>{detail}</td></tr>")
        html.append("</table>")

        if site["leaks"]:
            html.append("<h3>⚠️ Server Leaks</h3><ul>")
            for k, v in site["leaks"].items():
                html.append(f"<li><b>{escape(k)}:</b> {escape(v)}</li>")
            html.append("</ul>")

        html.append("<h3>Consolidated Recommendations</h3><ol>")
        if site['issues']:
            seen = set()
            for issue in sorted(site['issues'], key=lambda x: list(SEVERITY_PENALTY.keys()).index(x['severity']) if x['severity'] in SEVERITY_PENALTY else 99):
                rec = issue['recommendation']
                if rec not in seen:
                    seen.add(rec)
                    html.append(f'<li><span class="severity-{issue["severity"]}">[{issue["severity"]}]</span> {escape(rec)}</li>')
        else:
            html.append("<li>No recommendations — excellent security!</li>")
        html.append("</ol><hr>")

    html.append(f"<footer><small>Generated by Security Header Analyzer on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</small></footer>")
    html.append("</body></html>")

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(html))

    console.print(f"[green]HTML report saved:[/green] {report_path}")
    return report_path


# ============================================================
# JSON REPORT
# ============================================================
def generate_json_report(results):
    os.makedirs("reports", exist_ok=True)
    timestamp   = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    scan_dir    = os.path.join("reports", f"scan_{timestamp}")
    os.makedirs(scan_dir, exist_ok=True)
    report_path = os.path.join(scan_dir, "report.json")

    json_data = []
    for site in results:
        if "error" in site:
            json_data.append({"url": site['url'], "error": site['error']})
            continue
        json_site = {
            "url":               site['url'],
            "grade":             site['grade'],
            "score":             site['score'],
            "highest_cvss":      calculate_highest_cvss(site['issues']),
            "https_redirect":    site['https'],
            "tls_info":          site['tls_info'],
            "h2_info":           site['h2_info'],
            "cors_info":         site['cors_info'],
            "security_txt_info": site['security_txt_info'],
            "robots_info":       {k: v for k, v in site['robots_info'].items() if k != 'content'},
            "sri_info":          site['sri_info'],
            "js_libraries":      site['js_libraries'],
            "dep_info":          site['dep_info'],
            "cookie_details":    site['cookie_details'],
            "server_fingerprint": site['server_fingerprint'],
            "http_metadata":     site['http_metadata'],
            "leaks":             site['leaks'],
            # NEW FEATURES
            "waf_info":          site.get('waf_info', {}),
            "dns_info":          site.get('dns_info', {}),
            "secret_info":       site.get('secret_info', {}),
            "graphql_info":      site.get('graphql_info', {}),
            "issues":            site['issues']
        }
        json_data.append(json_site)

    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(json_data, f, indent=2)

    console.print(f"[green]JSON report saved:[/green] {report_path}")
    return report_path


# ============================================================
# PDF REPORT
# ============================================================
def generate_pdf_report(results):
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, HRFlowable
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import inch

        os.makedirs("reports", exist_ok=True)
        timestamp   = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        scan_dir    = os.path.join("reports", f"scan_{timestamp}")
        os.makedirs(scan_dir, exist_ok=True)
        report_path = os.path.join(scan_dir, "report.pdf")

        doc    = SimpleDocTemplate(report_path, pagesize=A4, leftMargin=0.75*inch, rightMargin=0.75*inch)
        styles = getSampleStyleSheet()
        story  = []

        title_style = ParagraphStyle('Title',  parent=styles['Heading1'], fontSize=20, spaceAfter=20, alignment=1)
        h2_style    = ParagraphStyle('H2',     parent=styles['Heading2'], fontSize=14, spaceAfter=8,  textColor=colors.HexColor('#1a5276'))
        h3_style    = ParagraphStyle('H3',     parent=styles['Heading3'], fontSize=11, spaceAfter=6,  textColor=colors.HexColor('#5d6d7e'))
        normal      = styles['Normal']

        def make_table(data, col_widths=None):
            t = Table(data, colWidths=col_widths)
            t.setStyle(TableStyle([
                ('BACKGROUND',   (0,0), (-1,0),  colors.HexColor('#2c3e50')),
                ('TEXTCOLOR',    (0,0), (-1,0),  colors.white),
                ('FONTNAME',     (0,0), (-1,0),  'Helvetica-Bold'),
                ('FONTSIZE',     (0,0), (-1,-1), 9),
                ('ALIGN',        (0,0), (-1,-1), 'LEFT'),
                ('BOTTOMPADDING',(0,0), (-1,-1), 5),
                ('TOPPADDING',   (0,0), (-1,-1), 5),
                ('GRID',         (0,0), (-1,-1), 0.5, colors.HexColor('#bdc3c7')),
                ('ROWBACKGROUNDS',(0,1),(-1,-1), [colors.white, colors.HexColor('#f2f3f4')]),
            ]))
            return t

        story.append(Paragraph("Security Header Analyzer", title_style))
        story.append(Paragraph(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", normal))
        story.append(Spacer(1, 12))

        for site in results:
            if "error" in site:
                story.append(Paragraph(f"ERROR: {site['url']} — {site['error']}", h2_style))
                continue

            story.append(Paragraph(f"Target: {site['url']}", h2_style))

            # WAF
            waf = site.get('waf_info', {})
            story.append(Paragraph("WAF Detection", h3_style))
            waf_text = f"{'Detected: ' + waf['name'] + ' (Confidence: ' + waf.get('confidence','') + ')' if waf.get('detected') else 'No WAF detected'}"
            story.append(Paragraph(waf_text, normal))
            story.append(Spacer(1, 6))

            # DNS Security
            dns = site.get('dns_info', {})
            story.append(Paragraph("DNS Security", h3_style))
            if not dns.get("error"):
                spf = dns.get("spf", {})
                dmarc = dns.get("dmarc", {})
                caa = dns.get("caa", {})
                dnssec = dns.get("dnssec", {})
                dns_data = [
                    ["Record", "Status", "Details"],
                    ["SPF",    "FOUND" if spf.get("found") else "MISSING",    spf.get("record", "")[:60] or ""],
                    ["DMARC",  "FOUND" if dmarc.get("found") else "MISSING",  f"policy={dmarc.get('policy','N/A')}"],
                    ["CAA",    "FOUND" if caa.get("found") else "MISSING",    ", ".join(caa.get("records", []))[:60]],
                    ["DNSSEC", "ENABLED" if dnssec.get("enabled") else "NOT DETECTED", ""],
                ]
                story.append(make_table(dns_data, [1*inch, 1.2*inch, 4.3*inch]))
            else:
                story.append(Paragraph(dns.get("error", ""), normal))
            story.append(Spacer(1, 8))

            # Secrets
            secrets = site.get('secret_info', {})
            story.append(Paragraph("Secret Scanning", h3_style))
            story.append(Paragraph(f"Scanned {secrets.get('scanned_bytes',0)//1024} KB | Found: {secrets.get('total_count',0)} secret(s)", normal))
            if secrets.get("secrets_found"):
                sec_data = [["Type", "Severity", "Masked Value"]]
                for s in secrets["secrets_found"]:
                    sec_data.append([s["type"], s["severity"], s["masked_value"]])
                story.append(make_table(sec_data, [2.5*inch, 1*inch, 3*inch]))
            story.append(Spacer(1, 8))

            # GraphQL
            gql = site.get('graphql_info', {})
            story.append(Paragraph("GraphQL Security", h3_style))
            if gql.get("found"):
                gql_data = [
                    ["Check", "Result"],
                    ["Endpoint",            gql.get("endpoint","")],
                    ["Introspection",       "ENABLED" if gql.get("introspection_enabled") else "DISABLED"],
                    ["Batching",            "ENABLED" if gql.get("batching_enabled") else "DISABLED"],
                    ["Depth Limiting",      "YES" if gql.get("depth_limiting") else "NO"],
                    ["Complexity Limiting", "YES" if gql.get("complexity_limiting") else "NO"],
                    ["Playground",          "EXPOSED" if gql.get("playground_exposed") else "NOT EXPOSED"],
                ]
                story.append(make_table(gql_data, [2.5*inch, 4*inch]))
            else:
                story.append(Paragraph("No GraphQL endpoint detected.", normal))
            story.append(Spacer(1, 8))

            tls_status     = site['tls_info'].get('status', 'Unknown')
            cert_expires   = site['tls_info'].get('expires', 'Unknown')
            days_remaining = site['tls_info'].get('days_remaining', 'Unknown')
            cert_info      = f"{cert_expires} ({days_remaining} days)"
            summary_data   = [
                ["Metric", "Value"],
                ["Grade",              site['grade']],
                ["Score",              f"{site['score']}/100"],
                ["Highest CVSS",       f"{calculate_highest_cvss(site['issues']):.1f}"],
                ["HTTPS Redirect",     "YES" if site['https'] else "NO"],
                ["TLS Status",         tls_status],
                ["Certificate Expires",cert_info],
                ["HTTP Protocol",      site['h2_info'].get('protocol', 'Unknown')],
                ["HTTP/2",             "YES" if site['h2_info'].get('supported') else "NO"],
                ["WAF",                waf.get('name', 'Unknown')],
                ["Secrets Found",      str(secrets.get('total_count', 0))],
                ["GraphQL Endpoint",   gql.get('endpoint') or "Not found"],
                ["Cookies With Issues",str(count_cookies_with_issues(site['cookie_details']))],
                ["High Risk Findings", str(count_high_risk(site['issues']))],
            ]
            story.append(Paragraph("Executive Summary", h3_style))
            story.append(make_table(summary_data, [2.5*inch, 4*inch]))
            story.append(Spacer(1, 10))

            story.append(Paragraph("CORS Analysis", h3_style))
            cors      = site['cors_info']
            cors_data = [["Header", "Value"], ["Status", cors.get('status', 'NOT_CONFIGURED')]]
            if cors.get('status') == "CONFIGURED":
                cors_data += [
                    ["Allow-Origin",      cors.get('acao', '')],
                    ["Allow-Credentials", cors.get('acac', '')],
                    ["Allow-Methods",     cors.get('acam', '')],
                ]
            story.append(make_table(cors_data, [2.5*inch, 4*inch]))
            for issue in [i for i in site['issues'] if 'CORS' in i['message']]:
                story.append(Paragraph(f"[{issue['severity']}] {issue['message']}", normal))
            story.append(Spacer(1, 10))

            story.append(Paragraph("JS Library Fingerprinting & CVEs", h3_style))
            libs = site['js_libraries']
            if libs:
                lib_data = [["Library", "Version", "CVEs"]]
                for name, info in libs.items():
                    vuln_count = len(info['vulnerabilities'])
                    lib_data.append([name, info['version'], f"{vuln_count} CVE(s)" if vuln_count else "None known"])
                story.append(make_table(lib_data, [1.8*inch, 1.2*inch, 3.5*inch]))
                for issue in [i for i in site['issues'] if 'CVE-' in i['message']]:
                    story.append(Paragraph(f"[{issue['severity']}] {issue['message']}", normal))
            else:
                story.append(Paragraph("No known JS libraries detected.", normal))
            story.append(Spacer(1, 10))

            story.append(Paragraph("Subresource Integrity", h3_style))
            sri = site['sri_info']
            story.append(Paragraph(f"External Scripts: {len(sri.get('external_scripts',[]))} | Coverage: {sri.get('sri_coverage',100)}%", normal))
            story.append(Spacer(1, 10))

            story.append(Paragraph("Dependency Scanning", h3_style))
            dep = site['dep_info']
            if dep['exposed_manifests']:
                for m in dep['exposed_manifests']:
                    story.append(Paragraph(f"EXPOSED: {m['url']}", normal))
            else:
                story.append(Paragraph("No exposed dependency manifests found.", normal))
            story.append(Spacer(1, 10))

            story.append(Paragraph("Security Headers", h3_style))
            header_data = [["Header", "Status", "Details"]]
            for result in site["results"]:
                if result["status"] == "OK":
                    detail = result['desc']
                else:
                    parts = [f"[{i['severity']}] {i['message']}: {i['recommendation']}" for i in result["issues"]]
                    detail = " | ".join(parts)
                header_data.append([result['header'], result['status'], detail[:120]])
            story.append(make_table(header_data, [1.8*inch, 0.8*inch, 4*inch]))
            story.append(Spacer(1, 10))

            story.append(Paragraph("Consolidated Recommendations", h3_style))
            seen = set()
            for issue in sorted(site['issues'], key=lambda x: list(SEVERITY_PENALTY.keys()).index(x['severity']) if x['severity'] in SEVERITY_PENALTY else 99):
                rec = issue['recommendation']
                if rec not in seen:
                    seen.add(rec)
                    story.append(Paragraph(f"• [{issue['severity']}] {rec}", normal))
            story.append(Spacer(1, 20))
            story.append(HRFlowable(width="100%"))
            story.append(Spacer(1, 20))

        doc.build(story)
        console.print(f"[green]PDF report saved:[/green] {report_path}")
        return report_path

    except ImportError:
        console.print("[yellow]PDF generation requires reportlab. Install with: pip install reportlab[/yellow]")
    except Exception as e:
        console.print(f"[red]Error generating PDF: {str(e)}[/red]")


# ============================================================
# MAIN
# ============================================================
async def main():
    parser = argparse.ArgumentParser(description="Security Header Analyzer")
    parser.add_argument("url",    nargs="?", help="Target URL")
    parser.add_argument("--file", help="File containing URLs (one per line)")
    parser.add_argument("--threads", type=int, default=10)
    parser.add_argument("--report", choices=["html", "json", "pdf"], help="Auto-save report in this format")
    args = parser.parse_args()

    if args.file:
        with open(args.file, encoding="utf-8") as f:
            urls = [line.strip() for line in f if line.strip()]
    elif args.url:
        urls = [args.url]
    else:
        console.print("\n[bold cyan]Security Header Analyzer [/bold cyan]")
        console.print("[dim]Author: Soumit Santra[/dim]")
        console.print("[dim]Enter target URL(s), comma-separated. Example: google.com, github.com[/dim]\n")
        raw = input("> ").strip()
        if not raw:
            console.print("[red]No URL provided.[/red]")
            return
        urls = [u.strip() for u in raw.split(",") if u.strip()]

    semaphore = asyncio.Semaphore(args.threads)

    connector = aiohttp.TCPConnector(
        ssl=False,
        limit=50,
        limit_per_host=10,
        ttl_dns_cache=300,
    )

    async with aiohttp.ClientSession(
        connector=connector,
        headers={"User-Agent": "SecurityHeaderAnalyzer/12.0"}
    ) as session:
        tasks   = [scan_target(session, url, semaphore) for url in urls]
        results = await asyncio.gather(*tasks)

    results = list(results)
    results.sort(key=lambda x: x.get("score", 0))

    for result in results:
        print_result(result)

    if args.report:
        fmt = args.report
    else:
        console.print("\n[bold]Save report?[/bold]")
        save = input("Save report? (y/n): ").strip().lower()
        if save not in ("y", "yes"):
            console.print("[dim]No report saved.[/dim]")
            return

        console.print("\n[bold]Select report format:[/bold]")
        console.print("1. HTML  2. JSON  3. PDF")
        choice = input("Enter choice (1-3): ").strip()
        fmt    = {"1": "html", "2": "json", "3": "pdf"}.get(choice)

    valid_results = [r for r in results if "error" not in r]
    if fmt == "html":
        generate_html_report(valid_results)
    elif fmt == "json":
        generate_json_report(valid_results)
    elif fmt == "pdf":
        generate_pdf_report(valid_results)
    else:
        console.print("[red]Invalid choice. No report saved.[/red]")


if __name__ == "__main__":
    asyncio.run(main())