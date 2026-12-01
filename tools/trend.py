#!/usr/bin/env python3
"""
DabbaDash Historical Security Trend Tracker (Day 11)
====================================================
Parses plan.csv, extracts the 7-character commit SHA, validates headers,
and appends/updates a unique row in trend.csv.

Usage:
  python3 tools/trend.py <commit_sha> <plan_csv> <trend_csv>
"""

import csv
import os
import sys
from datetime import datetime, timezone


EXPECTED_TREND_HEADERS = ["timestamp", "commit_sha", "p1", "p2", "p3", "total"]


def count_priorities(plan_csv: str) -> tuple:
    if not os.path.isfile(plan_csv):
        raise ValueError(f"Plan CSV file not found: {plan_csv}")

    with open(plan_csv, "r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or "Priority" not in reader.fieldnames:
            raise ValueError(f"Invalid plan CSV header in {plan_csv}: missing 'Priority' column")

        p1 = p2 = p3 = 0
        for row in reader:
            prio = (row.get("Priority") or "").strip().upper()
            if prio == "P1":
                p1 += 1
            elif prio == "P2":
                p2 += 1
            elif prio == "P3":
                p3 += 1

    return p1, p2, p3, (p1 + p2 + p3)


def update_trend(commit_sha: str, plan_csv: str, trend_csv: str) -> dict:
    short_sha = (commit_sha or "").strip()[:7]
    if not short_sha:
        raise ValueError("Commit SHA must be a non-empty string")

    p1, p2, p3, total = count_priorities(plan_csv)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    existing_rows = []
    if os.path.isfile(trend_csv) and os.path.getsize(trend_csv) > 0:
        with open(trend_csv, "r", encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames != EXPECTED_TREND_HEADERS:
                raise ValueError(
                    f"Invalid trend CSV headers in {trend_csv}: expected {EXPECTED_TREND_HEADERS}, got {reader.fieldnames}"
                )
            for row in reader:
                if (row.get("commit_sha") or "").strip() != short_sha:
                    existing_rows.append(row)

    new_row = {
        "timestamp": timestamp,
        "commit_sha": short_sha,
        "p1": str(p1),
        "p2": str(p2),
        "p3": str(p3),
        "total": str(total),
    }
    existing_rows.append(new_row)

    parent = os.path.dirname(trend_csv)
    if parent:
        os.makedirs(parent, exist_ok=True)

    with open(trend_csv, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=EXPECTED_TREND_HEADERS)
        writer.writeheader()
        for row in existing_rows:
            writer.writerow(row)

    return new_row


def main():
    if len(sys.argv) != 4:
        print("Usage: python3 tools/trend.py <commit_sha> <plan_csv> <trend_csv>", file=sys.stderr)
        sys.exit(2)

    commit_sha, plan_csv, trend_csv = sys.argv[1], sys.argv[2], sys.argv[3]
    try:
        row = update_trend(commit_sha, plan_csv, trend_csv)
        print(f"[TREND] Logged SHA {row['commit_sha']} -> P1={row['p1']}, P2={row['p2']}, P3={row['p3']}, Total={row['total']} into {trend_csv}")
    except ValueError as err:
        print(f"[TREND ERROR] {err}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    main()
