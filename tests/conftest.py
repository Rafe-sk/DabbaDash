"""
Pytest shared fixtures for DabbaDash security test suite.
Ensures isolated CI database (instance/day6_test.db) and test environment secrets are used
without modifying app.py or production orders.db.
"""

import json
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))
ENV_PATH = BASE_DIR / "day6_test_env.json"
TEST_DB_PATH = BASE_DIR / "instance" / "day6_test.db"


def pytest_configure(config):
    if ENV_PATH.is_file():
        with open(ENV_PATH, "r", encoding="utf-8") as f:
            creds = json.load(f)
        if creds.get("DAY6_FLASK_SECRET"):
            os.environ.setdefault("FLASK_SECRET_KEY", creds["DAY6_FLASK_SECRET"])
            os.environ.setdefault("SECRET_KEY", creds["DAY6_FLASK_SECRET"])
    if TEST_DB_PATH.is_file():
        os.environ.setdefault("DABBADASH_TEST_DB", str(TEST_DB_PATH))
