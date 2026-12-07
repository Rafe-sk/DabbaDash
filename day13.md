# Day 13 – Zero Trust Scorecard & Step-Up Authentication (`G3_DabbaDash_Orders`)

**Application:** DabbaDash Food Delivery Order Platform (Group 3)  
**Course:** ITM Secure Application Development  
**References:** NIST SP 800-207 (Zero Trust Architecture), NIST SP 800-63B §7.2 (Reauthentication), CISA Zero Trust Maturity Model v2.0 (2023)

---

## 1. CISA ZTMM v2.0 Zero Trust Scorecard (DabbaDash)

> Rating rule: Every stage is backed by concrete file/line or tool evidence. Any capability without evidence defaults to **Traditional**.

### 5 Core Pillars

| Pillar | Stage | Evidence (Files, Lines & Verification) | Next Step |
|---|:---:|---|---|
| **1. Identity** | **Advanced** *(Upgraded from Initial)* | • Argon2id password hashing + safe MD5 migration (`app.py:105-137`)<br>• Account lockout after 5 failures (`app.py:141-155`)<br>• TOTP MFA with anti-replay for `admin` (`app.py:327-352`, `mfa_enroll.html`, `mfa_verify.html`)<br>• **New (Day 13):** Step-Up Re-Authentication `@fresh_login(300)` + `/reauth` on `/admin` (`app.py:440-460`, `app.py:772-805`) | Enforce TOTP verification inside `/reauth` as well as password; extend step-up to sensitive API actions. |
| **2. Devices** | **Traditional** *(Weakest Pillar — Design Only)* | • No device inventory, MDM/EDR posture check, or User-Agent session binding is enforced; any browser/client holding a valid cookie or token is accepted. | **Design:** Add User-Agent hash session binding (`session["_ua_hash"]`) on login and validate in `before_request`; in production, require MDM device compliance posture headers from an IdP/proxy. |
| **3. Networks** | **Traditional** *(Design Only)* | • Runs locally on `127.0.0.1:5050` over plain HTTP (`SESSION_COOKIE_SECURE=False` in `app.py:59`) with SQLite on the same host. | **Design:** Enforce TLS 1.3 / HTTPS everywhere (`SESSION_COOKIE_SECURE=True`, HSTS), place reverse proxy, Flask app tier, and PostgreSQL DB in separate micro-segmented VLANs/security groups with deny-by-default east-west rules and mTLS. |
| **4. Applications & Workloads** | **Advanced** | • Server-side per-request authorization (`login_required`, `api_auth`, `api_order` IDOR check `app.py:865-930`, `web_status` FSM `app.py:696-738`)<br>• Automated CI/CD quality gate (`.github/workflows/security.yml` running Bandit, Semgrep, `pip-audit`, Gitleaks, `pytest`, `api_fuzzer.py`, OWASP ZAP)<br>• Hardened `/assistant` AI guardrails (`addons/assistant.py`) | Consolidate route-level authorization checks into a single central `can_access(user, action, resource)` policy engine. |
| **5. Data** | **Initial** | • DPDP Act customer PII masking for riders on delivered orders (`app.py:680-692`, `app.py:918-922`)<br>• Safe SQL profile projection omitting password/MFA secrets (`app.py:975`)<br>• AI assistant role-scoped SQL queries (`addons/assistant.py:get_scoped_records()`) | Classify DB columns (PII/financial) and encrypt `phone`, `address`, and `mfa_secret` at rest using envelope encryption / SQLCipher or KMS keys. |

### 3 Cross-Cutting Capabilities

| Capability | Stage | Evidence | Next Step |
|---|:---:|---|---|
| **6. Visibility & Analytics** | **Initial** | • Structured security logging (`auth_logger` in `app.py:29-30`, logging auth failures, access denials, MFA, and `STEP_UP_*` events)<br>• JSON-lines request telemetry (`addons/activity_log.py` -> `logs/activity.log`) + Day 12 anomaly detector (`detect.py`) | Forward logs to a centralized SIEM and trigger automated session revocation when `detect.py` raises `HIGH` alerts. |
| **7. Automation & Orchestration** | **Advanced** | • Automated GitHub Actions DevSecOps pipeline (`.github/workflows/security.yml`) with `--fail-on P1` blocking gate (`tools/report_parser.py`), `trend.py`, and nightly `detect.py` job | Add automated risk-based account throttling / step-up triggers driven directly by live `detect.py` anomaly scores. |
| **8. Governance** | **Initial** | • OWASP ASVS 5.0 checklist (`ASVS_CHECKLIST.md`), Day 3/4/6/7/9/11/12 audit reports, password blocklist policy (`app.py:36-40`), and pre-commit hooks (`.githooks/pre-commit`) | Formalize periodic access-review schedule, key rotation SOPs, and incident response runbooks. |

### Weakest Pillar Analysis (Bring on Day 14)
- **Weakest Pillars:** **Devices** and **Networks** (both **Traditional**).
- **Why Devices is the weakest code-level gap:** Because DabbaDash runs on a local `127.0.0.1` environment without an enterprise MDM/IdP, the app currently performs **zero device verification**. If a session cookie is stolen from a user's browser, an attacker on a completely different device/OS can replay it until the 15-minute idle timeout expires.
- **How we would fix it in production:** Bind sessions to a hashed `User-Agent` fingerprint + require TLS client certificates / MDM posture claims for staff consoles, alongside micro-segmented network tiers (Web -> App -> DB on isolated ports with mTLS).

---

## 2. Mapping DabbaDash to the 7 NIST SP 800-207 Tenets

| # | NIST SP 800-207 Tenet | Status | DabbaDash Evidence & Gap Analysis |
|:---:|---|:---:|---|
| **1** | All data sources and computing services are considered resources | **Meet** | App routes, `/api/v1/*` JSON endpoints, `/assistant`, `orders.db`, and `logs/` are explicitly defined and gated by auth/RBAC. |
| **2** | All communication is secured regardless of network location | **Miss** | Local dev runs over plain HTTP (`127.0.0.1:5050`, `SESSION_COOKIE_SECURE=False`). Production requires TLS/HTTPS termination and encrypted DB links. |
| **3** | Access to individual enterprise resources is granted on a per-session basis | **Meet** | Short 15-min idle session timeout (`app.py:45, 292-302`), 24h signed HMAC tokens (`app.py:356-361`), per-order IDOR checks (`api_order`), and 5-min step-up window (`@fresh_login(300)`). |
| **4** | Access is determined by dynamic policy (identity, context, behavioral attributes) | **Partly Meet** | Decisions use DB role + ownership + order state machine + **authentication freshness (`auth_time`)** via `@fresh_login(300)` and lockout status, but do not yet factor in device posture or live anomaly risk scores. |
| **5** | Enterprise monitors and measures integrity and security posture of all assets | **Partly Meet** | CI/CD pipeline (Bandit, Semgrep, `pip-audit`, Gitleaks, ZAP, API Fuzzer) continuously verifies code & dependencies, though endpoint/OS device posture is not checked. |
| **6** | All resource authentication and authorization are dynamic and strictly enforced | **Meet** | Every request re-loads user/role from SQLite (`current_user()`, `api_user()`), verifies HMAC/CSRF tokens, and enforces `@fresh_login(300)` before `/admin` opens. |
| **7** | Collect as much information as possible about assets/network/comms to improve security | **Meet** | `auth_logger` logs auth, access-denied, MFA, and step-up events; `addons/activity_log.py` records every HTTP request for `detect.py` anomaly analysis. |

---

## 3. Zero Trust Control Implemented in Code: Step-Up Re-Authentication

**Control Chosen:** Step-Up Re-Authentication (`@fresh_login(300)` + `/reauth`) for sensitive administrative access (`/admin`), implementing **NIST SP 800-63B §7.2** and **NIST SP 800-207 Tenets 3, 4, and 6**.

### 3.1 Code Changes Made

1. **`app.py` (Imports & Decorator, lines 8, 439–460):**
   - Imported `functools`.
   - Added `STEP_UP_MAX_AGE_SECONDS = 300` (5 minutes) and `fresh_login(max_age=300)`:
     ```python
     def fresh_login(max_age=STEP_UP_MAX_AGE_SECONDS):
         """Require recent credential verification before opening sensitive pages."""
         def wrap(fn):
             @functools.wraps(fn)
             def inner(*args, **kwargs):
                 user = current_user()
                 if not user:
                     return redirect(url_for("login"))
                 now = datetime.now().timestamp()
                 auth_time = session.get("auth_time", 0)
                 age = int(now - auth_time) if auth_time else -1
                 if not auth_time or (now - auth_time > max_age):
                     auth_logger.warning(
                         "STEP_UP_REQUIRED: uid='%s' role='%s' path='%s' auth_age_s='%s'",
                         user["id"], user["role"], request.path, age
                     )
                     session["next"] = request.path
                     return redirect(url_for("reauth"))
                 return fn(*args, **kwargs)
             return inner
         return wrap
     ```
2. **`app.py` (Freshness Timestamp at Login, lines 536, 586, 619):**
   - Recorded `session["auth_time"] = session["_last_active"]` upon successful login in `login()`, `mfa_enroll()`, and `mfa_verify()`.
3. **`app.py` (`/reauth` Route & `/admin` Protection, lines 773–806):**
   - Added `@app.route("/reauth", methods=["GET", "POST"])` decorated with `@login_required()`.
   - Validates CSRF token, verifies password against DB via `verify_and_rehash_password(user, password)`, logs `STEP_UP_SUCCESS` or `STEP_UP_FAILED`, updates `session["auth_time"]`, and safely redirects back to `session.pop("next", "/")` (blocking open redirects).
   - Applied `@fresh_login(STEP_UP_MAX_AGE_SECONDS)` to `@app.route("/admin")` (`admin_home()`).
4. **`templates/reauth.html`:**
   - Added clean step-up password verification form with CSRF hidden input.
5. **`tests/test_zero_trust.py`:**
   - Added automated verification test `test_step_up_reauth_blocks_stale_session_and_logs`.

---

## 4. Verification Proof (Before vs. After + Automated Checks)

### 4.1 Step-Up Re-Authentication Live Behavior (`tests/test_zero_trust.py`)
- **Fresh admin session (`auth_time` < 300s):** `GET /admin` -> **200 OK**.
- **Stale admin session (`auth_time` 600s old > 300s — previously succeeded):** `GET /admin` -> **302 Redirect to `/reauth`** + logged `STEP_UP_REQUIRED: uid='1' role='admin' path='/admin' auth_age_s='600'`.
- **Incorrect password on `POST /reauth`:** Rejected (`Step-up verification failed`), logged `STEP_UP_FAILED`, and `/admin` remains blocked (`302 -> /reauth`).
- **Valid password on `POST /reauth`:** Refreshes `session["auth_time"]`, logs `STEP_UP_SUCCESS`, redirects to `/admin` -> **200 OK**.

### 4.2 Full Regression & SAST Verification
- **`./venv/bin/pytest tests/ -v`:** **11/11 passed** (10 Day 6 API security tests + 1 Day 13 Zero Trust step-up test).
- **`./venv/bin/bandit -r app.py tools/ detect.py addons/assistant.py addons/activity_log.py --exclude tools/tests --quiet`:** **0 issues**.
- **`semgrep scan --config p/python --config p/flask --config .semgrep/dabbadash.yml app.py addons/ detect.py tools/`:** **0 findings** across 155 rules.

---

## 5. Day 14 Presentation Guide (10–15 Minutes)

1. **Member 1 (ZTMM Scorecard):** Present the 5-pillar + 3-capability CISA ZTMM v2.0 scorecard; highlight **Identity** moving from `Initial` to `Advanced` and explain why **Devices** and **Networks** are our weakest pillars (`Traditional`).
2. **Member 2 (NIST SP 800-207 Tenet Map):** Walk through which of the 7 tenets DabbaDash meets (1, 3, 6, 7), partly meets (4, 5), and misses (2 — local HTTP).
3. **Member 3 (Code Walkthrough — `@fresh_login(300)` & `/reauth`):** Show `fresh_login()` and `reauth()` in `app.py` and explain how `auth_time` enforces context-aware re-authentication.
4. **Member 4 (Live Demo):** Show a fresh admin session opening `/admin`, then simulate a stale session (> 5 min) being redirected to `/reauth` with `STEP_UP_REQUIRED`, failing on wrong password (`STEP_UP_FAILED`), and unlocking on valid password (`STEP_UP_SUCCESS`).
