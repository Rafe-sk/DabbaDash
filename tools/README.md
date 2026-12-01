# DabbaDash API Fuzzer (`tools/api_fuzzer.py`)

**Group:** G3 DabbaDash  
**Course:** ITM Secure Application Development — Day 10 Task  
**Role:** Automated API Robustness & Boundary Security Fuzzer  
**Design:** Follows the Seven Habits of Secure Tool Development (Argparse, Scope Guard, Timeouts, Meaningful Exit Codes, Dual Output, Deterministic Payloads, Boundary Awareness).

---

## 1. What It Checks

The fuzzer systematically attacks every API endpoint and web form of DabbaDash across 4 core vulnerability dimensions:

1. **Wrong Types (Type Confusion & Casting Faults):**
   - Injects integers, floats, booleans, arrays, dictionaries, and nulls into expected string fields (e.g., `username`, `password`, `full_name`, `phone`, `address`, `delivery_note`).
   - Injects strings or non-numeric structures into expected integer/numeric fields (e.g., `restaurant_id`, `items`, `qty`, `total`, `amount`).
   - Replaces collections with primitives (e.g., `items: "not_a_list"`).

2. **Huge Strings (Boundary & Buffer Limits):**
   - Sends large payloads (1,000 to 10,000 characters) to test buffer limits, memory consumption, and truncation guards.
   - Tests format string specifiers (`%s%s%s%s%d%n`) to detect unsafe string formatting.
   - Tests SQL and XSS metacharacters (`admin' OR 1=1; --`, `<script>alert(1)</script>`).

3. **Negative & Extreme Numbers (Business Logic Boundaries):**
   - Sends negative integers and floats (`-1`, `-99999`, `-499.99`) to order quantities, totals, and restaurant IDs.
   - Tests zero values (`0`) on mandatory positive counts.
   - Injects extreme integer boundaries ($10^{20}$) to trigger integer overflow exceptions (e.g., SQLite 64-bit signed integer limits).

4. **Missing Fields (Schema & Completeness Ingestion):**
   - Sends completely empty payloads (`{}`).
   - Systematically omits mandatory parameters one by one (e.g., omitting `password`, `username`, `restaurant_id`, `items`).
   - Sends whitespace-only and empty strings (`""`).

---

## 2. Scope Guard & Safety Controls

The fuzzer includes a hardcoded **Scope Guard** that parses the target URL:
- **Allowed Hosts:** `127.0.0.1`, `localhost`, `::1`.
- **Enforcement:** If any non-local target (e.g., `google.com`, external IP) is passed via `--target`, the tool immediately aborts with exit code `2` and displays a critical scope guard violation alert.
- **Timeouts:** Every network request is bounded by a `--timeout` (default: 5.0 seconds) to prevent infinite hangs.

---

## 3. How to Run It

### Basic Execution:
```bash
# Run against the local DabbaDash server (default: http://127.0.0.1:5050)
python3 tools/api_fuzzer.py

# Custom target port or timeout
python3 tools/api_fuzzer.py --target http://127.0.0.1:5051 --timeout 3.0 --output fuzzer_report.json

# Verbose execution with per-request logging
python3 tools/api_fuzzer.py --target http://127.0.0.1:5050 -v
```

### Command Line Arguments (`argparse`):
- `--target`, `-t` (str): Target base URL (default: `http://127.0.0.1:5050`). Strictly restricted to `127.0.0.1` / `localhost`.
- `--timeout` (float): Timeout in seconds for each HTTP request (default: `5.0s`).
- `--output`, `-o` (str): Output path for the generated JSON report (default: `fuzzer_report.json`).
- `--verbose`, `-v`: Enable detailed per-request logging.

### Exit Codes:
- **`0` (PASS):** All inputs handled safely; zero HTTP 500 errors or crashes detected.
- **`1` (FAIL / VULNERABILITIES DETECTED):** One or more HTTP 500 Internal Server Errors or crashes occurred.
- **`2` (CONFIG / SCOPE ERROR):** Scope guard violation or invalid CLI argument.

---

## 4. Test Results: Original vs. Hardened Application

| Metric | Original Version (Port 5051) | Hardened Version (Port 5050) | Status |
|---|:---:|:---:|:---:|
| **Total Endpoints Tested** | 12 | 12 | Complete API Coverage |
| **Total Fuzz Requests Sent** | 367 | 367 | Exhaustive Matrix |
| **Safe Client Responses (4xx)** | 109 | **229** | Proper Schema Validation |
| **Unhandled Server Errors (500)** | **135 FAILURES** | **0 FAILURES** | **-100% Crashes (Fixed)** |
| **Exit Code** | **1 (Vulnerable)** | **0 (Clean)** | **Ready for CI/CD Pipeline** |

---

## 5. One Real Finding It Made

### Vulnerability: Type Confusion Denial of Service in `API Login` & `API Register`
- **Location:** `app.py:52`, `check_login()` & `api_login()`
- **Trigger:** Sending JSON payload `{"username": 12345, "password": "Password@123"}` or `{"username": "admin", "password": 12345}`.
- **Root Cause:**
  ```python
  username = data.get("username", "").strip()  # AttributeError: 'int' object has no attribute 'strip'
  return hashlib.md5(password.encode()).hexdigest()  # AttributeError: 'int' object has no attribute 'encode'
  ```
  The original application assumed incoming values were always strings. Passing an integer, list, or null caused unhandled Python exceptions (`AttributeError`), resulting in **HTTP 500 Internal Server Error** and leaking server debug stack traces.
- **Remediation in Hardened Code:**
  ```python
  if not isinstance(username, str) or not isinstance(password, str):
      return jsonify({"ok": False, "error": "username and password must be strings"}), 400
  ```
  All types are validated prior to invoking string methods, responding with clean **HTTP 400 Bad Request**.

---

## 6. What the Fuzzer CANNOT Detect (Its Limitations)

1. **Semantic Authorization & BFLA/IDOR Flaws:**
   - If an endpoint returns HTTP `200 OK` with sensitive data belonging to another user (IDOR on `/api/v1/orders/1`), the fuzzer sees a valid HTTP 200 response and considers it successful. It cannot judge whether the caller *should* have access.
2. **Business Logic Flaws:**
   - If a customer modifies their order status from `Placed` directly to `Delivered` via PATCH and the server returns `200 OK`, the fuzzer cannot detect this business rule violation because no 500 crash occurred.
3. **Passive Information Disclosure in 200 Responses:**
   - If a profile endpoint cleanly returns a user object containing a hashed password or secret key, the response status is `200 OK`. The fuzzer checks for crashes and server exceptions, not sensitive field leakages.
4. **Subtle Race Conditions:**
   - Concurrency bugs (e.g. TOCTOU on coupon double-spend) require synchronized concurrent requests, which single-threaded fuzzers do not detect.

---

## 7. Code Walk-Through: Key Functions (Day 11 Presentation)

1. **`generate_fuzz_payloads()` (Lines 87–130):**
   - Modular dictionary defining mutations across wrong types, huge strings, negative numbers, and missing fields.
2. **`fuzz_endpoint()` (Lines 267–365):**
   - Automatically adapts payloads based on endpoint schema: injects type mutations, omits fields, and validates HTTP status codes.
