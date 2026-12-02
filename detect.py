#!/usr/bin/env python3
"""
DabbaDash Activity Log Anomaly Detector (Day 12 - Part A)
=========================================================
Detects suspicious patterns in JSON-lines activity logs (logs/sample_activity.log
and live logs/activity.log) with minimal false alarms.

Detection Rules:
  1. BRUTE_FORCE                - >= 8 failed logins for same (IP, username) in 5 mins
  2. CREDENTIAL_STUFFING        - >= 5 distinct usernames failed from same IP in 10 mins
  3. OFF_HOURS_UNSEEN_IP_LOGIN  - Successful login during 00:00-05:59 from an unseen IP
  4. RECORD_SCRAPING            - >= 25 distinct numeric resource IDs accessed in 5 mins
  5. AUTHZ_PROBING_BURST (Own)  - >= 5 HTTP 401/403 responses from same IP in 5 mins

Standard Library Only: argparse, collections, datetime, json, os, re, sys
"""

import argparse
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta


ID_PATH_RE = re.compile(r"^(/api/v\d+/[a-zA-Z0-9_-]+)/(\d+)$")


def parse_logs(log_path: str) -> list:
    if not os.path.isfile(log_path):
        print(f"[ERROR] Log file not found: {log_path}", file=sys.stderr)
        sys.exit(2)

    events = []
    with open(log_path, "r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                entry["_dt"] = datetime.fromisoformat(entry["ts"])
                events.append(entry)
            except (json.JSONDecodeError, KeyError, ValueError) as exc:
                print(f"[WARN] Skipping malformed log line {lineno}: {exc}", file=sys.stderr)
    events.sort(key=lambda e: e["_dt"])
    return events


def detect_anomalies(events: list) -> list:
    alerts = []

    # Track known daytime IPs per username for Rule 3
    normal_hour_ips = defaultdict(set)
    for e in events:
        if e.get("event") == "login" and e.get("result") == "success":
            if 7 <= e["_dt"].hour <= 22 and e.get("username"):
                normal_hour_ips[e["username"]].add(e.get("ip"))

    # Rule 1: Brute Force (same IP + same username, >= 8 failures in 5 min window)
    fail_by_ip_user = defaultdict(list)
    for e in events:
        if e.get("event") == "login" and e.get("result") in ("failure", "locked"):
            key = (e.get("ip", "?"), e.get("username", "?"))
            fail_by_ip_user[key].append(e)

    for (ip, uname), evs in fail_by_ip_user.items():
        left = 0
        triggered = False
        for right in range(len(evs)):
            while evs[right]["_dt"] - evs[left]["_dt"] > timedelta(minutes=5):
                left += 1
            count = right - left + 1
            if count >= 8 and not triggered:
                alerts.append({
                    "rule": "BRUTE_FORCE",
                    "severity": "HIGH",
                    "ip": ip,
                    "user": uname,
                    "window_start": evs[left]["ts"],
                    "window_end": evs[-1]["ts"],
                    "count": len(evs),
                    "detail": f"{len(evs)} failed logins against user '{uname}' from IP {ip}",
                })
                triggered = True

    # Rule 2: Credential Stuffing (same IP, >= 5 distinct usernames failed in 10 mins)
    fail_by_ip = defaultdict(list)
    for e in events:
        if e.get("event") == "login" and e.get("result") in ("failure", "locked"):
            fail_by_ip[e.get("ip", "?")].append(e)

    for ip, evs in fail_by_ip.items():
        left = 0
        triggered = False
        for right in range(len(evs)):
            while evs[right]["_dt"] - evs[left]["_dt"] > timedelta(minutes=10):
                left += 1
            distinct_users = {x.get("username", "") for x in evs[left:right + 1] if x.get("username")}
            if len(distinct_users) >= 5 and not triggered:
                all_distinct = {x.get("username", "") for x in evs if x.get("username")}
                alerts.append({
                    "rule": "CREDENTIAL_STUFFING",
                    "severity": "HIGH",
                    "ip": ip,
                    "user": f"{len(all_distinct)} distinct usernames",
                    "window_start": evs[left]["ts"],
                    "window_end": evs[-1]["ts"],
                    "count": len(evs),
                    "detail": f"IP {ip} failed logins across {len(all_distinct)} distinct usernames ({len(evs)} attempts)",
                })
                triggered = True

    # Rule 3: Off-hours login (00:00 - 05:59) from an unseen IP
    for e in events:
        if e.get("event") == "login" and e.get("result") == "success":
            hr = e["_dt"].hour
            uname = e.get("username", "?")
            ip = e.get("ip", "?")
            if 0 <= hr <= 5 and ip not in normal_hour_ips.get(uname, set()):
                alerts.append({
                    "rule": "OFF_HOURS_UNSEEN_IP_LOGIN",
                    "severity": "MEDIUM",
                    "ip": ip,
                    "user": uname,
                    "window_start": e["ts"],
                    "window_end": e["ts"],
                    "count": 1,
                    "detail": f"Successful login for '{uname}' at {e['ts']} from unseen IP {ip}",
                })

    # Rule 4: Record Scraping / IDOR Enumeration (>= 25 distinct numeric IDs in 5 mins)
    api_id_hits = defaultdict(list)
    for e in events:
        m = ID_PATH_RE.match(e.get("path", ""))
        if m:
            actor = (e.get("ip", "?"), e.get("user_id"))
            api_id_hits[(actor, m.group(1))].append((e["_dt"], e["ts"], m.group(2)))

    for (actor, prefix), hits in api_id_hits.items():
        left = 0
        triggered = False
        for right in range(len(hits)):
            while hits[right][0] - hits[left][0] > timedelta(minutes=5):
                left += 1
            distinct_ids = {h[2] for h in hits[left:right + 1]}
            if len(distinct_ids) >= 25 and not triggered:
                all_ids = {h[2] for h in hits}
                alerts.append({
                    "rule": "RECORD_SCRAPING",
                    "severity": "HIGH",
                    "ip": actor[0],
                    "user": f"user_id={actor[1]}",
                    "window_start": hits[left][1],
                    "window_end": hits[-1][1],
                    "count": len(hits),
                    "detail": f"Actor (ip={actor[0]}, user_id={actor[1]}) enumerated {len(all_ids)} IDs on {prefix}/<id>",
                })
                triggered = True

    # Rule 5 (Custom Rule): Repeated 401/403 Authorization Probing Burst (>= 5 in 5 mins)
    authz_errors = defaultdict(list)
    for e in events:
        if e.get("status") in (401, 403):
            authz_errors[e.get("ip", "?")].append(e)

    for ip, evs in authz_errors.items():
        left = 0
        triggered = False
        for right in range(len(evs)):
            while evs[right]["_dt"] - evs[left]["_dt"] > timedelta(minutes=5):
                left += 1
            if (right - left + 1) >= 5 and not triggered:
                paths = sorted({x.get("path", "") for x in evs})
                alerts.append({
                    "rule": "AUTHZ_PROBING_BURST",
                    "severity": "MEDIUM",
                    "ip": ip,
                    "user": str(evs[left].get("user_id")),
                    "window_start": evs[left]["ts"],
                    "window_end": evs[-1]["ts"],
                    "count": len(evs),
                    "detail": f"IP {ip} triggered {len(evs)} HTTP 401/403 responses across {', '.join(paths[:4])}",
                })
                triggered = True

    return alerts


def main():
    parser = argparse.ArgumentParser(description="DabbaDash Activity Log Anomaly Detector (Day 12)")
    parser.add_argument(
        "log_file", nargs="?", default="logs/sample_activity.log",
        help="Path to JSON-lines activity log (default: logs/sample_activity.log)"
    )
    parser.add_argument("--json", dest="json_out", default=None, help="Optional JSON output path")
    parser.add_argument("--fail-on-alert", action="store_true", help="Exit 1 if any alerts are detected")
    args = parser.parse_args()

    events = parse_logs(args.log_file)
    alerts = detect_anomalies(events)

    print("=" * 78)
    print("  DABBADASH ANOMALY DETECTOR (DAY 12)")
    print("=" * 78)
    print(f"  Log File       : {args.log_file}")
    print(f"  Events Scanned : {len(events)}")
    print(f"  Alerts Found   : {len(alerts)}")
    print("-" * 78)

    if alerts:
        for i, a in enumerate(alerts, 1):
            print(f"  [{i}] [{a['severity']}] {a['rule']}")
            print(f"      Detail : {a['detail']}")
            print(f"      Window : {a['window_start']} -> {a['window_end']}")
    else:
        print("  No anomalies detected.")
    print("=" * 78)

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"log_file": args.log_file, "events_scanned": len(events), "alerts": alerts}, fh, indent=2)

    if args.fail_on_alert and alerts:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
