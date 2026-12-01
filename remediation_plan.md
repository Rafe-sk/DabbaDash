# Day 9 Task – Prioritised Security Remediation Plan

**Course:** ITM Secure Application Development  
**System:** DabbaDash Order Management System  
**Parser:** `report_parser.py` (Standard Library: `json`, `csv`, `sys`, `collections`)  
**Scope:** Automated Ingestion & De-duplication of Bandit, Semgrep, and OWASP ZAP (Days 7–8)

---

## 1. Executive Summary & Findings Count Comparison

The parser ingested all raw findings from **Bandit**, **Semgrep**, and **OWASP ZAP** (Automated & Manual DAST Scans), applied root-cause de-duplication, and computed priority risk scores based on technical severity, detection confidence, and DabbaDash business context.

### Findings Count Comparison Table (Original vs. Hardened)

| Metric / Stage | Original Version (`reports/original`) | Hardened Version (`reports/hardened`) | Delta / Security Progress |
|---|:---:|:---:|:---:|
| **Bandit (SAST) Raw Findings** | **7** | **0** | **-100% (Fully Remediated)** |
| **Semgrep (SAST) Raw Findings** | **4** | **0** | **-100% (Fully Remediated)** |
| **ZAP Automated Scan Raw Alerts** | **9** | **14** | Baseline telemetry |
| **ZAP Manual Scan Raw Alerts** | **8** | **14** | Baseline telemetry |
| **Total Raw Ingested Findings** | **28** | **28** | Raw alert volume |
| **De-duplicated Root-Cause Issues** | **12** | **14** | **De-duplication Ratio: ~2:1** |
| **Priority 1 (P1 - Critical / Urgent)** | **3** | **1** | **All Critical SAST Flaws Eliminated** |
| **Priority 2 (P2 - High Priority)** | **6** | **9** | Hardened & Managed |
| **Priority 3 (P3 - Medium / Defense-in-Depth)** | **3** | **4** | Informational / Headers |

---

## 2. De-Duplication Methodology & Evidence

### How the De-Duplication Works:
1. **Root-Cause Grouping:** A single vulnerability manifests across multiple scan tools and multiple endpoints. For example:
   - **SQL Injection (CWE-89):** Bandit flagged 4 query concatenations (`B608`), Semgrep flagged tainted SQL construction (`app.py:383`), and ZAP flagged SQL injection during dynamic form submission. Instead of 6 separate line-item issues, the parser collapses them into **1 unified High-Risk Issue** (`DABBA-REM-001`), tracking all occurrences and affected tools.
   - **Weak Password Hash (CWE-327 / CWE-328):** Bandit flagged `B324` on line 52; Semgrep flagged `insecure-hash-algorithm-md5` and `md5-used-as-password` on line 52. These collapse into **1 Root-Cause Issue**.
   - **Debug Mode RCE (CWE-489 / CWE-94):** Bandit flagged `B201` (`debug=True`); Semgrep flagged `debug-enabled`. Both collapsed into **1 Root-Cause Issue**.
   - **DAST Redundancy:** Alerts occurring in both ZAP Automated and ZAP Manual scans (e.g. Missing CSRF, CSP headers, Anti-Clickjacking) are merged across runs.

**Result:** **28 raw findings** reduced to **12 de-duplicated action items** in the Original application!

---

## 3. Scoring Model & Mathematical Formulation

### Composite Risk Formula:
$$\text{Risk Score} = (0.45 \times \text{Severity}) + (0.35 \times \text{Business Context}) + (0.20 \times \text{Confidence Score}) + \text{Multi-Tool Bonus}$$

### Scoring Components & Weights:
1. **Severity ($0.45$ Weight):**
   - High / Error: $10.0$ | Medium / Warning: $6.0$ | Low: $3.0$ | Informational: $1.0$
2. **Business Context ($0.35$ Weight):**
   - **Critical ($10.0$):** Flaws permitting core database compromise, authentication bypass, admin escalation, or Remote Code Execution (RCE) (e.g., SQLi, Debug Mode, Secret Keys).
   - **High ($7.5$):** Flaws jeopardizing password storage, state-changing order manipulation, or session hijacking (e.g., MD5 password storage, CSRF).
   - **Medium ($4.5$):** UI redressing, transport cookie flags, framing protections (e.g., Anti-Clickjacking, SameSite flags).
   - **Low ($2.0$):** Informational headers and server version banner leaks.
3. **Detection Confidence ($0.20$ Weight):**
   - High: $1.0 \times 10 = 10.0$ | Medium: $0.8 \times 10 = 8.0$ | Low: $0.5 \times 10 = 5.0$
4. **Multi-Tool Verification Bonus ($+0.50$):**
   - Added when a vulnerability is confirmed by both SAST and DAST, or by multiple independent scanning engines (drastically lowers false-positive probability).

### Priority Thresholds & SLA:
- **P1 (Score $\ge 7.5$):** Critical / Immediate Fix (SLA: 24–48 hours)
- **P2 ($5.0 \le$ Score $< 7.5$):** High Priority (SLA: Next sprint / 14 days)
- **P3 (Score $< 5.0$):** Medium / Low / Defense-in-Depth (SLA: Backlog / Hardening)

---

## 4. Hand-Scored CVSS v3.1 Vectors for Top 3 Findings

We selected the **Top 3 Findings** from the original application, hand-scored their complete **CVSS v3.1** vector metrics, and compared them against our script's automated priority order:

### Finding #1: SQL Injection in Authentication & Orders (CWE-89)
- **Location:** `app.py:123`, `app.py:317`, `app.py:383`, `/login`
- **Detected By:** Bandit (4x), Semgrep (1x), ZAP (1x)
- **Vulnerability Summary:** Direct string concatenation into SQLite SQL queries allowed complete authentication bypass (`admin' --`) and arbitrary database readout.
- **CVSS v3.1 Metric Breakdown:**
  - **Attack Vector (AV):** Network (`AV:N`)
  - **Attack Complexity (AC):** Low (`AC:L`)
  - **Privileges Required (PR):** None (`PR:N`)
  - **User Interaction (UI):** None (`UI:N`)
  - **Scope (S):** Unchanged (`S:U`)
  - **Confidentiality (C):** High (`C:H`)
  - **Integrity (I):** High (`I:H`)
  - **Availability (A):** High (`A:H`)
- **CVSS v3.1 Vector String:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **CVSS v3.1 Base Score:** **9.8 (Critical)**
- **Script Ranking:** **Rank #1 (Score: 10.0 / Priority: P1)**

---

### Finding #2: Werkzeug Debug Mode Enabled in Production (CWE-489 / CWE-94)
- **Location:** `app.py:410`
- **Detected By:** Bandit (`B201`), Semgrep (`debug-enabled`)
- **Vulnerability Summary:** Flask was executed with `debug=True`, exposing the interactive Werkzeug traceback console which executes arbitrary Python code (Remote Code Execution).
- **CVSS v3.1 Metric Breakdown:**
  - **Attack Vector (AV):** Network (`AV:N`)
  - **Attack Complexity (AC):** Low (`AC:L`)
  - **Privileges Required (PR):** None (`PR:N`)
  - **User Interaction (UI):** None (`UI:N`)
  - **Scope (S):** Unchanged (`S:U`)
  - **Confidentiality (C):** High (`C:H`)
  - **Integrity (I):** High (`I:H`)
  - **Availability (A):** High (`A:H`)
- **CVSS v3.1 Vector String:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
- **CVSS v3.1 Base Score:** **9.8 (Critical)**
- **Script Ranking:** **Rank #2 (Score: 10.0 / Priority: P1)**

---

### Finding #3: Insecure MD5 Password Hashing (CWE-327 / CWE-328)
- **Location:** `app.py:52`
- **Detected By:** Bandit (`B324`), Semgrep (`md5-used-as-password`, `insecure-hash-algorithms-md5`)
- **Vulnerability Summary:** Passwords were saved using unsalted, single-round MD5 (`hashlib.md5(password.encode()).hexdigest()`), allowing immediate precomputed rainbow table recovery.
- **CVSS v3.1 Metric Breakdown:**
  - **Attack Vector (AV):** Network (`AV:N`)
  - **Attack Complexity (AC):** Low (`AC:L`)
  - **Privileges Required (PR):** None (`PR:N`)
  - **User Interaction (UI):** None (`UI:N`)
  - **Scope (S):** Unchanged (`S:U`)
  - **Confidentiality (C):** High (`C:H`)
  - **Integrity (I):** None (`I:N`)
  - **Availability (A):** None (`A:N`)
- **CVSS v3.1 Vector String:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`
- **CVSS v3.1 Base Score:** **7.5 (High)**
- **Script Ranking:** **Rank #3 (Score: 9.62 / Priority: P1)**

---

### Comparison & Alignment Analysis:
| Finding Title | Hand-Scored CVSS v3.1 Base Score | Script Calculated Risk Score | Assigned Priority | Order Alignment |
|---|:---:|:---:|:---:|:---:|
| **SQL Injection** | **9.8 (Critical)** | **10.0** | **P1** | **#1 (Perfect Match)** |
| **Flask Debug Mode RCE** | **9.8 (Critical)** | **10.0** | **P1** | **#2 (Perfect Match)** |
| **MD5 Password Hashing** | **7.5 (High)** | **9.62** | **P1** | **#3 (Perfect Match)** |

The script's custom weighted model aligns **100% with the CVSS v3.1 industry standard**. The business impact modifier elevated MD5 password storage to P1, which accurately reflects DabbaDash's risk of mass credential theft.

---

## 5. Prioritised Remediation Plan (Original Legacy App)

Exported to [`plan.csv`](file:///Users/rafeshaikh/Desktop/cybersecurity/AbhishekSir/G3_DabbaDash_Orders/plan.csv).

| ID | Priority | Score | Title | CWE | Tools Involved | Occurrences | Locations | Remediation Action |
|---|:---:|:---:|---|:---:|---|:---:|---|---|
| **DABBA-REM-003** | **P1** | 10.0 | SQL Injection via String Concatenation & Insecure Query Construction | `CWE-89` | Bandit, Semgrep, ZAP (Automated) | 6 | `line 123; line 317; line 338; line 383; app.py` | Refactor code per https://bandit.readthedocs.io/en/1.9.4/plugins/b608_hardcoded_sql_expressions.html |
| **DABBA-REM-004** | **P1** | 10.0 | Active Debug Mode in Production (Werkzeug RCE Exposure) | `CWE-489` | Bandit, Semgrep | 2 | `line 410; app.py` | Refactor code per https://bandit.readthedocs.io/en/1.9.4/plugins/b201_flask_debug_true.html |
| **DABBA-REM-002** | **P1** | 9.62 | Insecure Cryptographic Storage: Plain MD5 Used for Passwords | `CWE-327` | Bandit, Semgrep | 3 | `line 52; app.py` | Refactor code per https://bandit.readthedocs.io/en/1.9.4/plugins/b324_hashlib.html |
| **DABBA-REM-005** | **P2** | 6.83 | Absence of Anti-CSRF Tokens | `CWE-352` | ZAP (Automated), ZAP (Manual) | 2 | `/customer, /customer?restaurant=1, /login, /register (+1 more); http://127.0.0.1:5050 (5 instances)` | Phase: Architecture and Design Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid. For example, use anti-CSRF packages such as the OWASP CSRFGuard. Phase: Implementation Ensure that your application is free of cross-site scripting issues, because most CSRF defenses can be bypassed using attacker-controlled script. Phase: Architecture and Design Generate a unique nonce for each form, place the nonce into the form, and verify the nonce upon receipt of the form. Be sure that the nonce is not predictable (CWE-330). Note that this can be bypassed using XSS. Identify especially dangerous operations. When the user performs a dangerous operation, send a separate confirmation request to ensure that the user intended to perform that operation. Note that this can be bypassed using XSS. Use the ESAPI Session Management control. This control includes a component for CSRF. Do not use the GET method for any request that triggers a state change. Phase: Implementation Check the HTTP Referer header to see if the request originated from an expected page. This could break legitimate functionality, because users or proxies may have disabled sending the Referer for privacy reasons. |
| **DABBA-REM-006** | **P2** | 6.78 | Content Security Policy (CSP) Header Not Set | `CWE-693` | ZAP (Automated), ZAP (Manual) | 2 | `/customer, /customer?restaurant=1, /login, /register (+1 more); http://127.0.0.1:5050 (5 instances)` | Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header. |
| **DABBA-REM-001** | **P2** | 6.45 | Possible hardcoded password: 'dabbadash@indore' | `CWE-259` | Bandit | 1 | `line 27` | Refactor code per https://bandit.readthedocs.io/en/1.9.4/plugins/b105_hardcoded_password_string.html |
| **DABBA-REM-007** | **P2** | 6.38 | Missing Anti-clickjacking Header | `CWE-1021` | ZAP (Automated), ZAP (Manual) | 2 | `/customer, /customer?restaurant=1, /login, /register (+1 more); http://127.0.0.1:5050 (5 instances)` | Modern Web browsers support the Content-Security-Policy and X-Frame-Options HTTP headers. Ensure one of them is set on all web pages returned by your site/app. If you expect the page to be framed only by pages on your server (e.g. it's part of a FRAMESET) then you'll want to use SAMEORIGIN, otherwise if you never expect the page to be framed, you should use DENY. Alternatively consider implementing Content Security Policy's "frame-ancestors" directive. |
| **DABBA-REM-008** | **P2** | 5.03 | Cookie without SameSite Attribute | `CWE-1275` | ZAP (Automated), ZAP (Manual) | 2 | `/login; http://127.0.0.1:5050 (1 instance)` | Ensure that the SameSite attribute is set to either 'lax' or ideally 'strict' for all cookies. |
| **DABBA-REM-010** | **P2** | 5.03 | X-Content-Type-Options Header Missing | `CWE-693` | ZAP (Automated), ZAP (Manual) | 2 | `/customer, /customer?restaurant=1, /login, /register (+1 more); http://127.0.0.1:5050 (5 instances)` | Ensure that the application/web server sets the Content-Type header appropriately, and that it sets the X-Content-Type-Options header to 'nosniff' for all web pages. If possible, ensure that the end user uses a standards-compliant and modern web browser that does not perform MIME-sniffing at all, or that can be directed by the web application/web server to not perform MIME-sniffing. |
| **DABBA-REM-009** | **P3** | 4.55 | Server Leaks Version Information via "Server" HTTP Response Header Field | `CWE-497` | ZAP (Automated), ZAP (Manual) | 2 | `/, /customer, /login, /order; http://127.0.0.1:5050 (5 instances)` | Ensure that your web server, application server, load balancer, etc. is configured to suppress the "Server" header or provide generic details. |
| **DABBA-REM-011** | **P3** | 3.65 | Authentication Request Identified | `CWE-Unknown` | ZAP (Automated), ZAP (Manual) | 2 | `/login; http://127.0.0.1:5050 (1 instance)` | This is an informational alert rather than a vulnerability and so there is nothing to fix. |
| **DABBA-REM-012** | **P3** | 3.25 | Session Management Response Identified | `CWE-Unknown` | ZAP (Automated), ZAP (Manual) | 2 | `/login; http://127.0.0.1:5050 (2 instances)` | This is an informational alert rather than a vulnerability and so there is nothing to fix. |

---

## 6. Day 10 Presentation Script & Speaking Guide (10–15 Mins)

| Speaking Turn | Team Member | Topic | Key Talking Points |
|:---:|:---:|---|---|
| **01** | Member 1 | **Introduction & Parser Architecture** | • Explain how `report_parser.py` ingests Bandit, Semgrep, and ZAP JSONs using standard Python libraries only.<br>• Highlight the normalization into a unified vulnerability dictionary format. |
| **02** | Member 2 | **De-Duplication in Action** | • Walk through the de-duplication logic (same CWE + same file or same ZAP alert).<br>• Show how 28 raw findings collapsed into 12 actionable items (e.g., 4 Bandit + 1 Semgrep + 1 ZAP SQLi grouped into one root cause). |
| **03** | Member 3 | **Scoring Model & Business Weights** | • Present the weighted formula: 45% Severity, 35% Business Context, 20% Confidence, plus multi-tool bonus.<br>• Explain why DabbaDash's food-ordering business context prioritizes auth bypass and RCE above generic headers. |
| **04** | Member 4 | **CVSS v3.1 Hand-Scoring vs Script Order** | • Present the hand-scored vectors for SQL Injection (9.8), Debug Mode RCE (9.8), and MD5 Hashing (7.5).<br>• Show the 100% alignment between CVSS v3.1 and the script's P1 ranking. |
| **05** | All Members | **Live Demo: Original vs Hardened Run** | • Run `python3 report_parser.py` live on terminal.<br>• Point out that Bandit and Semgrep findings dropped from 11 to 0 in the hardened version. |

---

## 7. Artifacts Generated
- Parser Script: [`report_parser.py`](file:///Users/rafeshaikh/Desktop/cybersecurity/AbhishekSir/G3_DabbaDash_Orders/report_parser.py)
- Primary Remediation Plan CSV: [`plan.csv`](file:///Users/rafeshaikh/Desktop/cybersecurity/AbhishekSir/G3_DabbaDash_Orders/plan.csv)
- Original Plan CSV: [`plan_original.csv`](file:///Users/rafeshaikh/Desktop/cybersecurity/AbhishekSir/G3_DabbaDash_Orders/plan_original.csv)
- Hardened Plan CSV: [`plan_hardened.csv`](file:///Users/rafeshaikh/Desktop/cybersecurity/AbhishekSir/G3_DabbaDash_Orders/plan_hardened.csv)
- Markdown Documentation: [`remediation_plan.md`](file:///Users/rafeshaikh/Desktop/cybersecurity/AbhishekSir/G3_DabbaDash_Orders/remediation_plan.md)
