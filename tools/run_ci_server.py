#!/usr/bin/env python3
"""
Run DabbaDash Flask server against isolated CI test DB (instance/day6_test.db)
so CI scans (ZAP / API Fuzzer) never touch production orders.db and app.py stays unmodified.
"""

import json
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

ENV_PATH = BASE_DIR / "day6_test_env.json"
TEST_DB_PATH = BASE_DIR / "instance" / "day6_test.db"

if ENV_PATH.is_file():
    with open(ENV_PATH, "r", encoding="utf-8") as f:
        creds = json.load(f)
    if creds.get("DAY6_FLASK_SECRET"):
        os.environ["FLASK_SECRET_KEY"] = creds["DAY6_FLASK_SECRET"]
        os.environ["SECRET_KEY"] = creds["DAY6_FLASK_SECRET"]

import app as dabbadash_app  # noqa: E402

if TEST_DB_PATH.is_file():
    dabbadash_app.DB_PATH = str(TEST_DB_PATH)

if __name__ == "__main__":
    dabbadash_app.init_db()
    port = int(os.environ.get("PORT", "5050"))
    dabbadash_app.app.run(host="127.0.0.1", port=port, debug=False)
