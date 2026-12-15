# Web & REST API Security Assessment — OWASP Juice Shop

**Assessor:** Puchala Pratheek Reddy  
**Assessment Date:** December 15, 2026  
**Target Environment:** OWASP Juice Shop Sandbox (`https://demo.owasp-juice.shop`)  
**Methodology:** OWASP Top 10 (2021), OWASP API Security Top 10 (2023), OWASP WSTG v4.2  
**Primary Tools:** Burp Suite Community Edition (Proxy, Repeater, Decoder), Browser DevTools  

---

## Overview

This repository contains a structured, evidence-based manual web and API security assessment executed within an authorized sandbox scope. The engagement focused on high-impact application security controls: **authentication mechanisms, session/token design, object- and function-level authorization, input validation, error handling, and cryptographic hygiene**.

Each finding includes reproducible HTTP request/response proof-of-concept (PoC) evidence, CVSS v3.1 severity scoring, root-cause analysis, developer-ready code remediation examples, and a formal retest verification checklist.

---

## Repository Structure

```text
Web-Security-Assessment/
├── README.md                       # Assessment overview, scope, and summary matrix
├── Assessment_Report.md            # Full technical findings, HTTP PoCs, and code fixes
├── Remediation_Verification.md     # Retest playbook and fix verification criteria
├── LICENSE                         # Repository license
└── screenshots/                    # Supporting Burp Suite Repeater & browser evidence
    ├── finding-01-sqli-login.png
    ├── finding-02-error-disclosure.png
    ├── finding-03-idor-basket.png
    ├── finding-04-dom-xss.png
    ├── finding-04-review-xss.png
    └── finding-05-user-exposure.png
```

---

## Summary of Findings

| ID | Vulnerability Title | Affected Endpoint | OWASP Mapping | Severity | CVSS v3.1 | Status |
| --- | --- | --- | --- | --- | --- | --- |
| **APPSEC-01** | SQL Injection Authentication Bypass | `POST /rest/user/login` | A03:2021 – Injection | **Critical** | `9.8` | Open |
| **APPSEC-02** | Broken Object Level Authorization (IDOR) | `GET /rest/basket/{id}` | API1:2023 – BOLA / A01:2021 | **High** | `7.5` | Open |
| **APPSEC-03** | Excessive User Data & Token Exposure | `GET /api/users` | API3:2023 – Broken Object Property Level Auth | **High** | `7.5` | Open |
| **APPSEC-04** | DOM-Based Cross-Site Scripting (XSS) & Unsanitized API Storage | `/#/search?q=` & `PUT /rest/products/{id}/reviews` | A03:2021 – Injection | **High** | `7.1` | Open |
| **APPSEC-05** | Weak Password Hashing (Unsalted MD5) & Credential Hash in JWT | `POST /rest/user/login` | A02:2021 – Cryptographic Failures | **High** | `7.4` | Open |
| **APPSEC-06** | Verbose SQLite Stack Trace & Query Disclosure | `POST /rest/user/login` | A05:2021 – Security Misconfiguration | **Medium** | `5.3` | Open |

---

## Key Takeaways & Developer Enablement Priorities

1. **Immediate (P0):** Replace string-interpolated SQL login queries with parameterized ORM queries to eliminate authentication bypass (`APPSEC-01`).
2. **Short-Term (P1):** Enforce server-side ownership checks on user-scoped resources (`/rest/basket/{id}`), restrict `/api/users` field serialization (`APPSEC-02`, `APPSEC-03`), strip password hashes from JWT payloads, and migrate password storage from MD5 to `bcrypt`/`Argon2id` (`APPSEC-05`).
3. **Hardening (P2):** Remove `bypassSecurityTrustHtml` sinks on client-side search parameters, enforce server-side HTML sanitization on review endpoints (`APPSEC-04`), and suppress internal stack traces in production error handlers (`APPSEC-06`).
