#!/usr/bin/env python3
"""
DabbaDash API Fuzzer (Day 10 Tool)
==================================
Group: G3 DabbaDash
Task: Send wrong types, huge strings, negative numbers, missing fields to every endpoint; list every 500 error.
Follows the Seven Habits of Secure Tool Development:
  1. Standardized CLI inputs via argparse
  2. Scope guard: Strictly restricted to 127.0.0.1 / localhost
  3. Strict timeouts on all network calls (no indefinite hanging)
  4. Meaningful exit codes (exit 1 on 500 errors / crashes, exit 0 when clean)
  5. Dual reporting: human-readable terminal summary + machine-readable JSON output
  6. Deterministic test generation covering all required fuzzing dimensions
  7. Clear documentation and boundary awareness (what it can and cannot detect)
Standard Library Only: urllib.request, http.client, json, argparse, time, sys
"""

import argparse
import http.cookiejar
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from urllib.parse import urlparse


# ==============================================================================
# 1. SCOPE GUARD
# ==============================================================================

def enforce_scope_guard(target_url: str):
    """
    Enforces that the fuzzer only ever targets 127.0.0.1 or localhost.
    Fails fast and aborts if any external hostname or public IP is provided.
    """
    parsed = urlparse(target_url)
    hostname = (parsed.hostname or "").lower()

    allowed_hosts = {"127.0.0.1", "localhost", "::1"}
    if hostname not in allowed_hosts:
        print("\n" + "=" * 78, file=sys.stderr)
        print(" [CRITICAL SCOPE GUARD VIOLATION]", file=sys.stderr)
        print(f" Target host '{hostname}' is NOT permitted!", file=sys.stderr)
        print(" Rule: Fuzzing is strictly restricted to 127.0.0.1 or localhost.", file=sys.stderr)
        print(" Aborting immediately to prevent unauthorized external traffic.", file=sys.stderr)
        print("=" * 78 + "\n", file=sys.stderr)
        sys.exit(2)


# ==============================================================================
# 2. HTTP CLIENT WITH COOKIE SUPPORT (STANDARD LIBRARY)
# ==============================================================================

class SafeHttpClient:
    """
    Safe HTTP client using Python standard library with cookiejar & timeout enforcement.
    """
    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        self.cookie_jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookie_jar)
        )

    def request(self, url: str, method: str = "GET", data=None, headers: dict = None, content_type: str = "json"):
        if headers is None:
            headers = {}
        else:
            headers = headers.copy()

        body = None
        if data is not None:
            if content_type == "json":
                headers["Content-Type"] = "application/json"
                body = json.dumps(data).encode("utf-8")
            elif content_type == "form":
                headers["Content-Type"] = "application/x-www-form-urlencoded"
                if isinstance(data, dict):
                    body = urllib.parse.urlencode(data).encode("utf-8")
                elif isinstance(data, str):
                    body = data.encode("utf-8")
            elif isinstance(data, (dict, list)):
                headers["Content-Type"] = "application/json"
                body = json.dumps(data).encode("utf-8")
            elif isinstance(data, str):
                body = data.encode("utf-8")
            elif isinstance(data, bytes):
                body = data

        headers.setdefault("User-Agent", "DabbaDash-APIFuzzer/1.0 (SecDev-Day10)")

        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        start_time = time.time()
        try:
            with self.opener.open(req, timeout=self.timeout) as resp:
                elapsed_ms = round((time.time() - start_time) * 1000, 2)
                resp_text = resp.read().decode("utf-8", errors="replace")
                return resp.status, resp_text, None, elapsed_ms
        except urllib.error.HTTPError as e:
            elapsed_ms = round((time.time() - start_time) * 1000, 2)
            resp_text = e.read().decode("utf-8", errors="replace")
            return e.code, resp_text, None, elapsed_ms
        except urllib.error.URLError as e:
            elapsed_ms = round((time.time() - start_time) * 1000, 2)
            return 0, "", f"Network/Connection Error: {e.reason}", elapsed_ms
        except Exception as e:
            elapsed_ms = round((time.time() - start_time) * 1000, 2)
            return 0, "", f"Client Exception: {e}", elapsed_ms


# ==============================================================================
# 3. FUZZ PAYLOAD GENERATOR
# ==============================================================================

def generate_fuzz_payloads():
    """
    Generates payloads across the 4 core dimensions required by Day 10 task:
      1. Wrong types (integers for strings, strings for numbers, arrays for primitives, nulls)
      2. Huge strings (buffer limits, 10k/50k strings, format strings)
      3. Negative numbers (-1, negative floats, 0, extreme values)
      4. Missing fields (empty objects, omitted required keys, empty strings)
    """
    return {
        "wrong_types": [
            ("int_instead_of_str", 12345),
            ("float_instead_of_str", 99.99),
            ("bool_instead_of_str", True),
            ("list_instead_of_primitive", ["malicious", "array", 1]),
            ("dict_instead_of_primitive", {"$gt": ""}),
            ("null_value", None),
            ("string_instead_of_int", "not_a_number"),
            ("string_instead_of_list", "should_be_a_list"),
        ],
        "huge_strings": [
            ("huge_str_1k", "A" * 1000),
            ("huge_str_10k", "B" * 10000),
            ("format_string", "%s%s%s%s%d%n%x%p"),
            ("sql_metacharacters", "admin' OR 1=1; -- /*"),
            ("xss_payload", "<script>alert(1)</script>"),
            ("path_traversal", "../../../../../../../../etc/passwd"),
        ],
        "negative_numbers": [
            ("negative_one", -1),
            ("negative_large", -99999),
            ("negative_float", -499.99),
            ("zero_value", 0),
            ("extreme_int", 99999999999999999999),
        ],
        "missing_fields": [
            ("empty_object", {}),
            ("empty_string", ""),
            ("whitespace_only", "   "),
        ]
    }


# ==============================================================================
# 4. ENDPOINT SPECIFICATIONS
# ==============================================================================

def get_target_endpoints():
    """
    Returns API and web endpoints of DabbaDash with baseline valid schemas.
    """
    return [
        {
            "name": "API Login",
            "path": "/api/v1/login",
            "method": "POST",
            "content_type": "json",
            "auth_required": False,
            "baseline": {"username": "admin", "password": "Password@123"},  # nosec B105
            "fields": {
                "username": "string",
                "password": "string"  # nosec B105
            }
        },
        {
            "name": "API Registration",
            "path": "/api/v1/register",
            "method": "POST",
            "content_type": "json",
            "auth_required": False,
            "baseline": {
                "username": "fuzz_target",
                "password": "Password@123",  # nosec B105
                "full_name": "Fuzz User",
                "phone": "9998887777",
                "address": "123 Test Street",
                "role": "customer"
            },
            "fields": {
                "username": "string",
                "password": "string",  # nosec B105
                "full_name": "string",
                "phone": "string",
                "address": "string",
                "role": "string"
            }
        },
        {
            "name": "API Create Order",
            "path": "/api/v1/orders",
            "method": "POST",
            "content_type": "json",
            "auth_required": True,
            "baseline": {
                "restaurant_id": 1,
                "items": [{"menu_id": 1, "qty": 2}],
                "total": 120.0,
                "delivery_note": "Handle with care"
            },
            "fields": {
                "restaurant_id": "int",
                "items": "list",
                "total": "number",
                "delivery_note": "string"
            }
        },
        {
            "name": "API Order Detail (GET)",
            "path": "/api/v1/orders/{order_id}",
            "method": "GET",
            "content_type": "params",
            "auth_required": True,
            "path_params": {"order_id": ["1", "-1", "abc", "9999999999", "A" * 500]}
        },
        {
            "name": "API Order Update (PATCH)",
            "path": "/api/v1/orders/1",
            "method": "PATCH",
            "content_type": "json",
            "auth_required": True,
            "baseline": {"status": "preparing", "delivery_note": "Updated note"},
            "fields": {
                "status": "string",
                "delivery_note": "string"
            }
        },
        {
            "name": "API User Profile (GET)",
            "path": "/api/v1/users/{user_id}",
            "method": "GET",
            "content_type": "params",
            "auth_required": True,
            "path_params": {"user_id": ["1", "-1", "abc", "9999999999"]}
        },
        {
            "name": "API Restaurant Menu",
            "path": "/api/v1/restaurants/{rid}/menu",
            "method": "GET",
            "content_type": "params",
            "auth_required": False,
            "path_params": {"rid": ["1", "-1", "abc", "9999999999"]}
        },
        {
            "name": "API Restaurant List",
            "path": "/api/v1/restaurants",
            "method": "GET",
            "content_type": "none",
            "auth_required": False
        },
        {
            "name": "API Admin Users List",
            "path": "/api/v1/admin/users",
            "method": "GET",
            "content_type": "none",
            "auth_required": True
        },
        {
            "name": "Web Console Login Form",
            "path": "/login",
            "method": "POST",
            "content_type": "form",
            "auth_required": False,
            "baseline": {"username": "admin", "password": "Password@123"},  # nosec B105
            "fields": {"username": "string", "password": "string"}  # nosec B105
        },
        {
            "name": "Web Console Order Form",
            "path": "/order",
            "method": "POST",
            "content_type": "form",
            "auth_required": True,
            "baseline": {
                "customer_name": "Test Customer",
                "item": "Special Thali",
                "amount": "150",
                "address": "456 Test Ave",
                "delivery_note": "Ring bell"
            },
            "fields": {
                "customer_name": "string",
                "item": "string",
                "amount": "number",
                "address": "string",
                "delivery_note": "string"
            }
        },
        {
            "name": "Web Console Status Update",
            "path": "/order/1/status",
            "method": "POST",
            "content_type": "form",
            "auth_required": True,
            "baseline": {"status": "delivered"},
            "fields": {"status": "string"}
        }
    ]


# ==============================================================================
# 5. AUTHENTICATION HELPER
# ==============================================================================

def obtain_auth_headers(client: SafeHttpClient, base_url: str):
    """
    Attempts to authenticate and retrieve a bearer token or session cookie.
    Tries credentials for both hardened and legacy environments.
    """
    candidates = [
        ("admin", "Admin@123"),
        ("priya", "Priya@123"),
        ("customer1", "Customer@123"),
        ("admin", "admin123"),
        ("admin", "admin")
    ]
    headers = {}

    for user, pwd in candidates:
        try:
            status, text, err, _ = client.request(
                f"{base_url}/api/v1/login",
                method="POST",
                data={"username": user, "password": pwd},
                content_type="json"
            )
            if status == 200:
                data = json.loads(text)
                token = data.get("token")
                if token:
                    headers["Authorization"] = f"Bearer {token}"
                    return headers, f"Authenticated as '{user}'"
        except (json.JSONDecodeError, TypeError, ValueError):
            continue

    # Fallback token for testing legacy unsigned Base64 (1:admin:admin)
    import base64
    fallback_token = base64.b64encode(b"1:admin:admin").decode()
    headers["Authorization"] = f"Bearer {fallback_token}"
    return headers, "Using generated Bearer token"


# ==============================================================================
# 6. CORE FUZZING EXECUTION
# ==============================================================================

def execute_fuzz_test(client: SafeHttpClient, base_url: str, ep: dict,
                      category: str, test_name: str, payload, auth_headers: dict):
    """
    Executes a single fuzz test against an endpoint and inspects the response.
    Returns: (finding_dict if HTTP 500 or crash else None, status_code)
    """
    url = f"{base_url}{ep['path']}"
    method = ep["method"]
    content_type = ep.get("content_type", "json")
    hdrs = auth_headers.copy() if ep.get("auth_required") else {}

    if content_type == "params":
        actual_url = url
        for k, v in (payload or {}).items():
            actual_url = actual_url.replace(f"{{{k}}}", str(v))
        url = actual_url
        status_code, resp_text, err_str, elapsed_ms = client.request(url, method="GET", headers=hdrs)
    elif content_type == "none":
        status_code, resp_text, err_str, elapsed_ms = client.request(url, method="GET", headers=hdrs)
    else:
        status_code, resp_text, err_str, elapsed_ms = client.request(
            url, method=method, data=payload, headers=hdrs, content_type=content_type
        )

    # Detect 500 Internal Server Error or server crash
    if status_code >= 500 or err_str is not None:
        body_preview = (resp_text[:200] if resp_text else err_str or "Empty Response").strip().replace("\n", " ")
        return {
            "endpoint": ep["name"],
            "path": ep["path"],
            "method": method,
            "category": category,
            "test_name": test_name,
            "status_code": status_code,
            "duration_ms": elapsed_ms,
            "payload_sent": str(payload)[:120],
            "response_snippet": body_preview,
            "vulnerability": f"Unhandled Server Exception (HTTP {status_code})" if status_code else "Server Crash / Denial of Service"
        }, status_code

    return None, status_code


def fuzz_endpoint(client: SafeHttpClient, base_url: str, ep: dict,
                  payloads_by_cat: dict, auth_headers: dict, verbose: bool):
    """
    Fuzzes a single endpoint across all 4 categories:
      - Wrong types
      - Huge strings
      - Negative numbers
      - Missing fields
    """
    findings = []
    status_counts = {200: 0, 300: 0, 400: 0, 500: 0}
    tests_run = 0

    # Case A: Path parameter fuzzing
    if ep.get("content_type") == "params" and "path_params" in ep:
        for param_name, param_values in ep["path_params"].items():
            for val in param_values:
                tests_run += 1
                cat = "wrong_types" if not str(val).isdigit() else ("huge_strings" if len(str(val)) > 50 else "negative_numbers")
                finding, sc = execute_fuzz_test(
                    client, base_url, ep, cat, f"path_{param_name}",
                    {param_name: val}, auth_headers
                )
                bucket = (sc // 100) * 100 if sc else 500
                status_counts[bucket] = status_counts.get(bucket, 0) + 1
                if finding:
                    findings.append(finding)
        return tests_run, findings, status_counts

    # Case B: GET endpoints without payload
    if ep["method"] == "GET" and ep.get("content_type") == "none":
        tests_run += 1
        finding, sc = execute_fuzz_test(client, base_url, ep, "baseline", "no_params", {}, auth_headers)
        bucket = (sc // 100) * 100 if sc else 500
        status_counts[bucket] = status_counts.get(bucket, 0) + 1
        if finding:
            findings.append(finding)
        return tests_run, findings, status_counts

    baseline = ep.get("baseline", {})
    fields = ep.get("fields", {})

    # 1. Missing Fields Fuzzing
    tests_run += 1
    finding, sc = execute_fuzz_test(client, base_url, ep, "missing_fields", "empty_payload", {}, auth_headers)
    bucket = (sc // 100) * 100 if sc else 500
    status_counts[bucket] = status_counts.get(bucket, 0) + 1
    if finding:
        findings.append(finding)

    for field in fields:
        partial = {k: v for k, v in baseline.items() if k != field}
        tests_run += 1
        finding, sc = execute_fuzz_test(client, base_url, ep, "missing_fields", f"omitted_{field}", partial, auth_headers)
        bucket = (sc // 100) * 100 if sc else 500
        status_counts[bucket] = status_counts.get(bucket, 0) + 1
        if finding:
            findings.append(finding)

    # 2. Wrong Types Fuzzing
    for field, f_type in fields.items():
        for test_name, val in payloads_by_cat["wrong_types"]:
            mutated = baseline.copy()
            mutated[field] = val
            tests_run += 1
            finding, sc = execute_fuzz_test(client, base_url, ep, "wrong_types", f"{field}_{test_name}", mutated, auth_headers)
            bucket = (sc // 100) * 100 if sc else 500
            status_counts[bucket] = status_counts.get(bucket, 0) + 1
            if finding:
                findings.append(finding)

    # 3. Huge Strings Fuzzing
    for field in fields:
        for test_name, val in payloads_by_cat["huge_strings"]:
            mutated = baseline.copy()
            mutated[field] = val
            tests_run += 1
            finding, sc = execute_fuzz_test(client, base_url, ep, "huge_strings", f"{field}_{test_name}", mutated, auth_headers)
            bucket = (sc // 100) * 100 if sc else 500
            status_counts[bucket] = status_counts.get(bucket, 0) + 1
            if finding:
                findings.append(finding)

    # 4. Negative Numbers Fuzzing
    for field, f_type in fields.items():
        if f_type in ["int", "number"]:
            for test_name, val in payloads_by_cat["negative_numbers"]:
                mutated = baseline.copy()
                mutated[field] = val
                tests_run += 1
                finding, sc = execute_fuzz_test(client, base_url, ep, "negative_numbers", f"{field}_{test_name}", mutated, auth_headers)
                bucket = (sc // 100) * 100 if sc else 500
                status_counts[bucket] = status_counts.get(bucket, 0) + 1
                if finding:
                    findings.append(finding)

    return tests_run, findings, status_counts


# ==============================================================================
# 7. MAIN ORCHESTRATION & REPORTING
# ==============================================================================

def run_fuzzer(args):
    target = args.target.rstrip("/")
    enforce_scope_guard(target)

    print("\n" + "=" * 78)
    print("  DABBADASH API FUZZER - DAY 10 SECURITY TOOLING")
    print("  Group: G3 DabbaDash | Scope: 127.0.0.1 (Strict Guard Active)")
    print("=" * 78)
    print(f"[*] Target Base URL : {target}")
    print(f"[*] Request Timeout : {args.timeout}s")
    print(f"[*] Output JSON Path: {args.output}")

    client = SafeHttpClient(timeout=args.timeout)
    auth_headers, auth_note = obtain_auth_headers(client, target)
    print(f"[*] Auth Status     : {auth_note}")

    endpoints = get_target_endpoints()
    payloads = generate_fuzz_payloads()

    total_tests = 0
    all_findings = []
    overall_status_counts = {200: 0, 300: 0, 400: 0, 500: 0}

    print(f"\n[*] Starting fuzzing across {len(endpoints)} endpoints...")
    print("-" * 78)
    print(f"{'Endpoint':<28} | {'Method':<6} | {'Tests':<6} | {'500 Errors':<10} | {'Status'}")
    print("-" * 78)

    for ep in endpoints:
        n_tests, findings, s_counts = fuzz_endpoint(
            client, target, ep, payloads, auth_headers, args.verbose
        )
        total_tests += n_tests
        all_findings.extend(findings)
        for k in s_counts:
            overall_status_counts[k] = overall_status_counts.get(k, 0) + s_counts[k]

        status_flag = "⚠️  VULN (500)" if findings else "✅ PASS (Safe)"
        print(f"{ep['name']:<28} | {ep['method']:<6} | {n_tests:<6} | {len(findings):<10} | {status_flag}")

    print("-" * 78)
    print("\n" + "=" * 78)
    print("  FUZZING EXECUTION SUMMARY")
    print("=" * 78)
    print(f"  • Total Endpoints Tested  : {len(endpoints)}")
    print(f"  • Total Fuzz Requests Sent: {total_tests}")
    print(f"  • 2xx Success (Handled)   : {overall_status_counts.get(200, 0)}")
    print(f"  • 3xx Redirects           : {overall_status_counts.get(300, 0)}")
    print(f"  • 4xx Client Errors (Safe): {overall_status_counts.get(400, 0)}")
    print(f"  • 5xx Server Errors (Fail): {len(all_findings)}")

    if all_findings:
        print("\n" + "!" * 78)
        print(f"  [ALERT] DETECTED {len(all_findings)} UNHANDLED SERVER EXCEPTION(S) (HTTP 500)!")
        print("!" * 78)
        print(f"\n{'#':<3} | {'Endpoint':<22} | {'Category':<16} | {'Test Trigger':<20} | {'Error Response'}")
        print("-" * 78)
        for idx, f in enumerate(all_findings, 1):
            print(f"{idx:<3} | {f['endpoint']:<22} | {f['category']:<16} | {f['test_name']:<20} | {f['response_snippet'][:24]}")
        print("-" * 78)
    else:
        print("\n" + "✓" * 78)
        print("  [SUCCESS] All invalid inputs, types, and boundaries safely handled with 4xx!")
        print("  Zero 500 Internal Server Errors detected.")
        print("✓" * 78)

    # Save JSON report
    report_data = {
        "tool": "DabbaDash API Fuzzer",
        "target": target,
        "timestamp": datetime.now().isoformat(),
        "scope_guard_verified": True,
        "summary": {
            "total_endpoints": len(endpoints),
            "total_requests": total_tests,
            "status_distribution": {
                "2xx": overall_status_counts.get(200, 0),
                "3xx": overall_status_counts.get(300, 0),
                "4xx": overall_status_counts.get(400, 0),
                "5xx": len(all_findings)
            },
            "findings_count": len(all_findings),
            "result": "FAIL" if all_findings else "PASS"
        },
        "findings": all_findings
    }

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2)
    print(f"\n[+] Full JSON security report written to: {args.output}")

    # Return exit code per Requirement 2:
    # Exit 1 when problems are found; exit 0 when clean
    if all_findings:
        print("\n[!] Exiting with code 1 (Vulnerabilities Detected).")
        sys.exit(1)
    else:
        print("\n[*] Exiting with code 0 (Clean - No 500 Errors).")
        sys.exit(0)


def main():
    parser = argparse.ArgumentParser(
        description="DabbaDash API Fuzzer: Send wrong types, huge strings, negative numbers, missing fields; list 500 errors."
    )
    parser.add_argument(
        "--target", "-t",
        default="http://127.0.0.1:5050",
        help="Target base URL to fuzz (default: http://127.0.0.1:5050). Strictly restricted to 127.0.0.1/localhost."
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Timeout in seconds for each HTTP request (default: 5.0s)."
    )
    parser.add_argument(
        "--output", "-o",
        default="fuzzer_report.json",
        help="Output path for the generated JSON report (default: fuzzer_report.json)."
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Enable detailed per-request logging."
    )

    args = parser.parse_args()
    run_fuzzer(args)


if __name__ == "__main__":
    main()
