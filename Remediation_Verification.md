# Remediation & Retest Verification Playbook

This document defines the standardized verification steps required before transitioning any finding from **Open** to **Verified / Closed** following developer remediation.

| Finding ID | Vulnerability | Retest Verification Steps | Pass Criteria | Retest Status |
| :--- | :--- | :--- | :--- | :--- |
| **APPSEC-01** | SQLi Auth Bypass (`POST /rest/user/login`) | Replay `{"email":"' OR 1=1--","password":"22"}` and `' UNION SELECT ...` payloads in Burp Repeater. | Endpoint returns `401 Unauthorized` with generic invalid credentials message; no JWT issued. | Pending Fix |
| **APPSEC-02** | Basket IDOR (`GET /rest/basket/{id}`) | Authenticate as User A and request User B's basket ID via Burp Repeater. | Endpoint returns `403 Forbidden` (or `404 Not Found`) without leaking basket data. | Pending Fix |
| **APPSEC-03** | User Data Exposure (`GET /api/users`) | Send `GET /api/users` with unauthenticated and non-admin customer tokens. | Returns `401`/`403` for non-admins; admin responses omit `deluxeToken` and `lastLoginIp`. | Pending Fix |
| **APPSEC-04** | DOM XSS & Review Input (`/#/search` & `PUT /reviews`) | Load `/#/search?q=<iframe src="javascript:alert(1)">` in browser; submit `<script>` in review API. | Payload renders as harmless escaped text; no `alert()` executes; API strips/rejects HTML tags. | Pending Fix |
| **APPSEC-05** | Weak Hash & JWT Secret Exposure | Decode newly issued login JWT on `jwt.io` and inspect stored password hash format. | JWT payload contains no `password` field; passwords hashed with `bcrypt`/`Argon2id`. | Pending Fix |
| **APPSEC-06** | Verbose Stack Trace (`POST /rest/user/login`) | Submit malformed JSON and SQL metacharacters (`'`, `"`, `\`) to login endpoint. | Returns sanitized `400`/`500` JSON without stack traces, file paths, or SQL query text. | Pending Fix |
