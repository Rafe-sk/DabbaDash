#!/usr/bin/env python3
"""
DabbaDash Consolidated DevSecOps Report Parser & Security Gate (Day 11)
=======================================================================
Ingests, validates, normalizes, de-duplicates, scores, and gates JSON reports from all 6 scanners:
  1. Bandit (SAST)
  2. Semgrep (SAST + Custom Rules)
  3. pip-audit (SCA Dependency Vulnerabilities)
  4. Gitleaks (Secrets Detection - with automatic secret redaction)
  5. OWASP ZAP (DAST Baseline / Automated / Manual)
  6. DabbaDash API Fuzzer (Day 10 Fuzzing Tool)

Exit Codes:
  0 -> Security gate PASSED (no findings meeting --fail-on threshold)
  1 -> Security gate FAILED (findings meet or exceed --fail-on threshold)
  2 -> Validation error (missing file, invalid JSON, or unrecognized schema)

Standard Library Only: json, csv, sys, os, re, argparse, collections
"""

import argparse
import csv
import json
import os
import re
import sys
from collections import defaultdict


# ==============================================================================
# 1. SCORING WEIGHTS & BUSINESS CONTEXT
# ==============================================================================

SEVERITY_WEIGHTS = {
    "CRITICAL": 10.0,
    "HIGH": 10.0,
    "ERROR": 10.0,
    "MEDIUM": 6.0,
    "WARNING": 6.0,
    "LOW": 3.0,
    "INFORMATIONAL": 1.0,
    "INFO": 1.0,
}

CONFIDENCE_MULTIPLIERS = {
    "HIGH": 1.0,
    "MEDIUM": 0.8,
    "LOW": 0.5,
}

PRIORITY_ORDER = {"P1": 3, "P2": 2, "P3": 1, "NONE": 0}


def get_business_context(cwe: str, title: str, source_tool: str = "") -> tuple:
    """Evaluates business impact on DabbaDash (1.0 - 10.0 scale)."""
    cwe_u = (cwe or "").upper()
    title_l = (title or "").lower()
    tool_l = (source_tool or "").lower()

    # Tier 1 (Critical - 10.0): Injection (SQLi, XSS/SSTI), RCE/Debug, Secret Leaks
    if any(k in cwe_u for k in ["CWE-89", "CWE-79", "CWE-94", "CWE-489", "CWE-798", "CWE-259"]) or \
       any(w in title_l for w in ["sql injection", "unescaped", "xss", "ssti", "debug", "hardcoded", "secret"]):
        return 10.0, "Critical Business Asset: Injection, RCE, Auth Bypass, or Secret Exposure"

    if "gitleaks" in tool_l:
        return 10.0, "Critical Business Asset: Exposed Credential / Secret in Source"

    # Tier 2 (High - 7.5): Unhandled 500 crashes, Vulnerable dependencies, Weak crypto, CSRF, Auth
    if any(k in cwe_u for k in ["CWE-327", "CWE-328", "CWE-352", "CWE-287", "CWE-639", "CWE-862", "CWE-915", "CWE-755"]) or \
       any(w in title_l for w in ["csrf", "md5", "hash", "token", "unhandled server exception", "cve", "ghsa"]):
        return 7.5, "High Business Asset: Availability Crash, Vulnerable Dependency, Auth/Crypto"

    if "pip-audit" in tool_l or "fuzzer" in tool_l:
        return 7.5, "High Business Asset: Supply Chain Vulnerability or API Crash"

    # Tier 3 (Medium - 4.5): Defense-in-depth headers, cookies, framing
    if any(k in cwe_u for k in ["CWE-1021", "CWE-1275", "CWE-693", "CWE-550", "CWE-1295"]) or \
       any(w in title_l for w in ["clickjacking", "cookie", "content-type", "csp"]):
        return 4.5, "Medium Business Asset: Defense-in-depth Header or Cookie Attribute"

    # Tier 4 (Low / Info - 2.0)
    return 2.0, "Low Business Asset: Passive Telemetry or Banner Leakage"


def calculate_risk_score(severity: str, confidence: str, business_score: float, multi_tool: bool = False) -> tuple:
    """Weighted composite risk score: 45% Severity + 35% Business + 20% Confidence (+0.5 multi-tool)."""
    sev_val = SEVERITY_WEIGHTS.get(severity.upper(), 3.0)
    conf_val = CONFIDENCE_MULTIPLIERS.get(confidence.upper(), 0.8) * 10.0

    score = (0.45 * sev_val) + (0.35 * business_score) + (0.20 * conf_val)
    if multi_tool:
        score += 0.50

    final_score = min(10.0, round(score, 2))
    if final_score >= 7.5:
        priority = "P1"
    elif final_score >= 5.0:
        priority = "P2"
    else:
        priority = "P3"

    return final_score, priority


# ==============================================================================
# 2. SANITIZATION & SCHEMA VALIDATION HELPERS
# ==============================================================================

def normalize_cwe(raw_cwe) -> str:
    if not raw_cwe or str(raw_cwe).strip() in ["-1", "0", "None", ""]:
        return "CWE-Unknown"
    s = str(raw_cwe).strip()
    if ":" in s:
        s = s.split(":")[0].strip()
    if not s.upper().startswith("CWE-"):
        s = f"CWE-{s}"
    return s.upper()


def clean_text(text: str) -> str:
    if not text:
        return ""
    cleaned = re.sub(r"<[^>]+>", " ", str(text))
    return re.sub(r"\s+", " ", cleaned).strip()


def redact_secret(text: str, mask_value: str = "") -> str:
    """Redacts secret values to prevent leaking credentials into CI logs or plan.csv."""
    if not text:
        return ""
    out = str(text)
    if mask_value and len(mask_value) >= 4:
        out = out.replace(mask_value, "***REDACTED***")
    # Also mask common API key / token patterns defensively
    out = re.sub(r"AIzaSy[0-9A-Za-z_-]{10,}", "***REDACTED***", out)
    out = re.sub(r"(ghp|gho|glpat)_[0-9A-Za-z_-]{10,}", "***REDACTED***", out)
    return out


# ==============================================================================
# 3. REPORT SCHEMA DETECTION & PARSERS (ALL 6 TOOLS)
# ==============================================================================

def detect_and_parse_report(filepath: str) -> tuple:
    """
    Loads, strictly validates schema, and normalizes findings from one JSON file.
    Raises ValueError on missing/invalid/unrecognized files.
    """
    if not os.path.isfile(filepath):
        raise ValueError(f"Report file not found: {filepath}")

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in {filepath}: {e}") from e
    except OSError as e:
        raise ValueError(f"Cannot read {filepath}: {e}") from e

    # Schema 1: Bandit
    if isinstance(data, dict) and "results" in data and "metrics" in data:
        return "Bandit", _parse_bandit(data)

    # Schema 2: Semgrep
    if isinstance(data, dict) and "results" in data and ("version" in data or "paths" in data or "errors" in data):
        return "Semgrep", _parse_semgrep(data)

    # Schema 3: pip-audit (dict format with "dependencies")
    if isinstance(data, dict) and "dependencies" in data and isinstance(data["dependencies"], list):
        return "pip-audit", _parse_pip_audit(data["dependencies"])

    # Schema 4: OWASP ZAP
    if isinstance(data, dict) and "site" in data and isinstance(data["site"], list):
        return "OWASP ZAP", _parse_zap(data, filepath)

    # Schema 5: DabbaDash API Fuzzer (Day 10)
    if isinstance(data, dict) and data.get("tool") == "DabbaDash API Fuzzer" and isinstance(data.get("findings"), list):
        return "API Fuzzer", _parse_api_fuzzer(data)

    # Schema 6: List-based reports (Gitleaks JSON array, null when empty, or pip-audit list format)
    if data is None and "gitleaks" in os.path.basename(filepath).lower():
        return "Gitleaks", []
    if isinstance(data, list):
        if len(data) == 0:
            # Valid empty findings array (e.g. Gitleaks 0 secrets found)
            tool_hint = "Gitleaks" if "gitleaks" in os.path.basename(filepath).lower() else "ListReport"
            return tool_hint, []
        first = data[0]
        if isinstance(first, dict) and ("RuleID" in first or "Secret" in first or "Match" in first):
            return "Gitleaks", _parse_gitleaks(data)
        if isinstance(first, dict) and "name" in first and "vulns" in first:
            return "pip-audit", _parse_pip_audit(data)

    raise ValueError(f"Unrecognized security report schema in {filepath}")


def _parse_bandit(data: dict) -> list:
    findings = []
    for r in data.get("results", []):
        cwe_obj = r.get("issue_cwe", {})
        findings.append({
            "source_tool": "Bandit",
            "rule_id": r.get("test_id", "Bxxx"),
            "title": clean_text(r.get("issue_text", "Bandit Finding")),
            "cwe": normalize_cwe(cwe_obj.get("id")),
            "file_or_endpoint": os.path.basename(r.get("filename", "app.py")),
            "location": f"line {r.get('line_number', '?')}",
            "severity": str(r.get("issue_severity", "MEDIUM")).upper(),
            "confidence": str(r.get("issue_confidence", "MEDIUM")).upper(),
            "evidence": redact_secret(str(r.get("code", "")).strip()[:140]),
            "remediation": f"Refactor code per {r.get('more_info', 'Bandit guidelines')}",
        })
    return findings


def _parse_semgrep(data: dict) -> list:
    findings = []
    sev_map = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
    for r in data.get("results", []):
        extra = r.get("extra", {})
        meta = extra.get("metadata", {})
        cwes = meta.get("cwe", [])
        raw_cwe = cwes[0] if isinstance(cwes, list) and cwes else (cwes if isinstance(cwes, str) else "")
        findings.append({
            "source_tool": "Semgrep",
            "rule_id": r.get("check_id", "semgrep-rule"),
            "title": clean_text(extra.get("message", "")).split(". ")[0][:140],
            "cwe": normalize_cwe(raw_cwe),
            "file_or_endpoint": os.path.basename(r.get("path", "app.py")),
            "location": f"line {r.get('start', {}).get('line', '?')}",
            "severity": sev_map.get(str(extra.get("severity", "WARNING")).upper(), "MEDIUM"),
            "confidence": str(meta.get("confidence", "MEDIUM")).upper(),
            "evidence": redact_secret(str(extra.get("lines", "")).strip()[:140]),
            "remediation": f"Remediate per Semgrep rule: {r.get('check_id')}",
        })
    return findings


def _parse_pip_audit(deps: list) -> list:
    findings = []
    for dep in deps:
        if not isinstance(dep, dict):
            continue
        pkg = dep.get("name", "unknown-pkg")
        ver = dep.get("version", "?")
        for v in dep.get("vulns", []):
            vuln_id = v.get("id", "CVE-UNKNOWN")
            fix_vers = v.get("fix_versions", [])
            fix_str = f"Upgrade {pkg}=={ver} to {', '.join(fix_vers)}" if fix_vers else f"Review/mitigate {vuln_id} in {pkg}"
            findings.append({
                "source_tool": "pip-audit",
                "rule_id": vuln_id,
                "title": f"Vulnerable dependency {pkg}=={ver} ({vuln_id})",
                "cwe": "CWE-1395",
                "file_or_endpoint": "requirements.txt",
                "location": f"{pkg}=={ver}",
                "severity": "HIGH",
                "confidence": "HIGH",
                "evidence": clean_text(v.get("description", ""))[:140],
                "remediation": fix_str,
            })
    return findings


def _parse_gitleaks(items: list) -> list:
    findings = []
    for item in items:
        if not isinstance(item, dict):
            continue
        rule_id = item.get("RuleID", "generic-secret")
        file_path = item.get("File", "unknown")
        line_no = item.get("StartLine", "?")
        raw_secret = str(item.get("Secret", ""))
        redacted_match = redact_secret(str(item.get("Match", "")), raw_secret)[:120]
        findings.append({
            "source_tool": "Gitleaks",
            "rule_id": f"GITLEAKS-{rule_id}",
            "title": f"Hardcoded Secret Detected ({rule_id}) in {os.path.basename(file_path)}",
            "cwe": "CWE-798",
            "file_or_endpoint": file_path,
            "location": f"line {line_no}",
            "severity": "CRITICAL",
            "confidence": "HIGH",
            "evidence": redacted_match or "***REDACTED***",
            "remediation": "Revoke/rotate exposed secret and load via environment variables.",
        })
    return findings


def _parse_zap(data: dict, filepath: str) -> list:
    findings = []
    scan_type = "ZAP (Automated)" if "auto" in os.path.basename(filepath).lower() else "ZAP"
    for site in data.get("site", []):
        site_name = site.get("@name", "")
        if site_name and "127.0.0.1" not in site_name and "localhost" not in site_name:
            continue
        for a in site.get("alerts", []):
            riskdesc = str(a.get("riskdesc", "Low (Medium)"))
            sev = riskdesc.split(" ")[0].upper()
            conf = riskdesc.split("(")[1].split(")")[0].upper() if "(" in riskdesc and ")" in riskdesc else "MEDIUM"
            instances = a.get("instances", [])
            uris = []
            for inst in instances:
                uri = inst.get("uri", "")
                if "5050" in uri:
                    uris.append(uri.split("5050")[-1])
                elif "://" in uri:
                    uris.append("/" + uri.split("://", 1)[1].split("/", 1)[-1])
            uniq_uris = sorted(list(set(uris)))
            loc_str = ", ".join(uniq_uris[:4]) if uniq_uris else "global"
            if len(uniq_uris) > 4:
                loc_str += f" (+{len(uniq_uris) - 4} more)"

            evidence = ""
            if instances:
                inst0 = instances[0]
                evidence = inst0.get("evidence") or inst0.get("attack") or inst0.get("param") or ""
            findings.append({
                "source_tool": scan_type,
                "rule_id": f"ZAP-{a.get('pluginId', a.get('alert', ''))}",
                "title": clean_text(a.get("alert", "ZAP Alert")),
                "cwe": normalize_cwe(a.get("cweid")),
                "file_or_endpoint": f"http://127.0.0.1:5050 ({len(instances)} instance(s))",
                "location": loc_str,
                "severity": sev,
                "confidence": conf,
                "evidence": clean_text(evidence)[:140],
                "remediation": clean_text(a.get("solution", "Apply defensive HTTP security controls.")),
            })
    return findings


def _parse_api_fuzzer(data: dict) -> list:
    findings = []
    for item in data.get("findings", []):
        endpoint = item.get("endpoint", "Unknown Endpoint")
        path = item.get("path", "/")
        cat = item.get("category", "fuzzing")
        trigger = item.get("test_name", "payload")
        status_code = item.get("status_code", 500)
        findings.append({
            "source_tool": "API Fuzzer",
            "rule_id": f"FUZZ-{cat.upper()}",
            "title": f"Unhandled Server Crash HTTP {status_code} on {endpoint} ({path})",
            "cwe": "CWE-755",
            "file_or_endpoint": path,
            "location": f"{item.get('method', 'POST')} {path} [{trigger}]",
            "severity": "HIGH",
            "confidence": "HIGH",
            "evidence": redact_secret(clean_text(item.get("response_snippet", "")))[:140],
            "remediation": "Validate incoming input types, lengths, and numeric bounds; return HTTP 400 instead of 500.",
        })
    return findings


# ==============================================================================
# 4. DE-DUPLICATION & PRIORITISATION
# ==============================================================================

def get_root_cause_key(finding: dict) -> tuple:
    cwe = finding["cwe"].upper()
    title = finding["title"].lower()
    rule_id = str(finding.get("rule_id", "")).lower()
    tool = finding["source_tool"]
    target = finding["file_or_endpoint"]

    if cwe == "CWE-89" or "sql injection" in title or "tainted-sql" in rule_id:
        return ("UNIFIED", "CWE-89", "SQL Injection")
    if cwe in ["CWE-327", "CWE-328"] or "md5" in title or "md5" in rule_id:
        return ("UNIFIED", "CWE-327", "Weak MD5 Hashing")
    if cwe in ["CWE-94", "CWE-489"] or "debug" in title or "debug" in rule_id:
        return ("UNIFIED", "CWE-489", "Debug Mode Exposure")
    if "ZAP" in tool:
        return ("DAST", cwe, finding["title"])
    if tool == "API Fuzzer":
        return ("FUZZ", cwe, target)
    if tool == "pip-audit":
        return ("SCA", finding["rule_id"], target)
    return (tool.upper(), cwe, target)


def deduplicate_and_score(raw_findings: list) -> list:
    groups = defaultdict(list)
    for f in raw_findings:
        groups[get_root_cause_key(f)].append(f)

    sev_rank = {"CRITICAL": 4, "HIGH": 3, "ERROR": 3, "MEDIUM": 2, "WARNING": 2, "LOW": 1, "INFORMATIONAL": 0, "INFO": 0}
    conf_rank = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}

    rows = []
    for idx, (key, items) in enumerate(groups.items(), 1):
        tools = sorted(list(set(it["source_tool"] for it in items)))
        cwe = items[0]["cwe"]
        title = items[0]["title"]
        highest_sev = max(items, key=lambda x: sev_rank.get(x["severity"], 1))["severity"]
        highest_conf = max(items, key=lambda x: conf_rank.get(x["confidence"], 2))["confidence"]

        locations = []
        for it in items:
            loc = it.get("location", "")
            if loc and loc not in locations:
                locations.append(loc)

        biz_score, _ = get_business_context(cwe, title, ", ".join(tools))
        multi_tool = len(tools) > 1 or len(items) > 1
        risk_score, priority = calculate_risk_score(highest_sev, highest_conf, biz_score, multi_tool)

        rows.append({
            "Finding_ID": f"DABBA-CI-{idx:03d}",
            "Priority": priority,
            "Risk_Score": risk_score,
            "Title": title,
            "CWE": cwe,
            "Tools": ", ".join(tools),
            "Occurrences": len(items),
            "Severity": highest_sev,
            "Confidence": highest_conf,
            "Business_Impact": biz_score,
            "Locations": "; ".join(locations[:5]),
            "Remediation": items[0].get("remediation", "Follow secure coding guidelines."),
        })

    rows.sort(key=lambda x: (PRIORITY_ORDER.get(x["Priority"], 0), x["Risk_Score"], x["Occurrences"]), reverse=True)
    for i, row in enumerate(rows, 1):
        row["Finding_ID"] = f"DABBA-CI-{i:03d}"
    return rows


def export_csv(rows: list, csv_path: str):
    parent = os.path.dirname(csv_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    fieldnames = [
        "Finding_ID", "Priority", "Risk_Score", "Title", "CWE",
        "Tools", "Occurrences", "Severity", "Confidence", "Business_Impact",
        "Locations", "Remediation"
    ]
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


# ==============================================================================
# 5. CLI GATE ENTRYPOINT
# ==============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="DabbaDash Consolidated DevSecOps Report Parser & Security Gate"
    )
    parser.add_argument(
        "reports", nargs="+",
        help="Paths to JSON scan reports (Bandit, Semgrep, pip-audit, Gitleaks, ZAP, API Fuzzer)"
    )
    parser.add_argument(
        "--fail-on", default="P1", choices=["P1", "P2", "P3", "NONE"],
        help="Minimum priority threshold that fails the CI security gate (default: P1)"
    )
    parser.add_argument(
        "--output-csv", default="plan.csv",
        help="Path to write prioritized remediation CSV (default: plan.csv)"
    )

    args = parser.parse_args()

    raw_findings = []
    tool_counts = {}

    for rpath in args.reports:
        try:
            tool_name, parsed_items = detect_and_parse_report(rpath)
        except ValueError as err:
            print(f"[VALIDATION ERROR] {err}", file=sys.stderr)
            sys.exit(2)
        raw_findings.extend(parsed_items)
        tool_counts[rpath] = (tool_name, len(parsed_items))

    deduped = deduplicate_and_score(raw_findings)
    export_csv(deduped, args.output_csv)

    p1 = sum(1 for r in deduped if r["Priority"] == "P1")
    p2 = sum(1 for r in deduped if r["Priority"] == "P2")
    p3 = sum(1 for r in deduped if r["Priority"] == "P3")

    print("=" * 78)
    print("  DABBADASH CONSOLIDATED DEVSECOPS SECURITY GATE REPORT")
    print("=" * 78)
    for rpath, (tname, cnt) in tool_counts.items():
        print(f"  * {tname:<15} ({os.path.basename(rpath)}): {cnt} raw finding(s)")
    print("-" * 78)
    print(f"  Raw Findings Total : {len(raw_findings)}")
    print(f"  De-duplicated Rows : {len(deduped)}")
    print(f"  Priority 1 (P1)    : {p1}")
    print(f"  Priority 2 (P2)    : {p2}")
    print(f"  Priority 3 (P3)    : {p3}")
    print(f"  CSV Roadmap Saved  : {args.output_csv}")
    print("-" * 78)

    if deduped:
        print("  Top Prioritised Findings:")
        for row in deduped[:5]:
            print(f"    - [{row['Priority']}] ({row['Risk_Score']}) {row['Title']} [{row['Tools']}]")
        print("-" * 78)

    threshold = PRIORITY_ORDER[args.fail_on]
    breached = False
    if threshold == 3 and p1 > 0:
        breached = True
    elif threshold == 2 and (p1 + p2) > 0:
        breached = True
    elif threshold == 1 and (p1 + p2 + p3) > 0:
        breached = True

    if breached:
        print(f"[SECURITY GATE FAILED] Findings detected meeting threshold: {args.fail_on}")
        sys.exit(1)

    print(f"[SECURITY GATE PASSED] No findings meeting threshold: {args.fail_on}")
    sys.exit(0)


if __name__ == "__main__":
    main()
