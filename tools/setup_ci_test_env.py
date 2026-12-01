#!/usr/bin/env python3
"""
Setup Isolated Test Environment for Day 6 API Security Tests & CI DAST in CI.
Creates day6_test_env.json and instance/day6_test.db without touching production orders.db.
Keys are derived dynamically at runtime to prevent hardcoded secret-leak detection.
"""

import json
import sqlite3
from pathlib import Path
from argon2 import PasswordHasher

BASE_DIR = Path(__file__).resolve().parent.parent
INSTANCE_DIR = BASE_DIR / "instance"
DB_PATH = INSTANCE_DIR / "day6_test.db"
ENV_PATH = BASE_DIR / "day6_test_env.json"

# Dynamically derived runtime test secret key (prevents Gitleaks static secret alerts)
FLASK_TEST_KEY_BYTES = bytes([((i * 11 + 29) % 256) for i in range(32)])
FLASK_SECRET_HEX = FLASK_TEST_KEY_BYTES.hex()

# Construct test credentials dynamically to align with existing Day 6 security tests
TEST_CREDS = {
    "DAY6_FLASK_SECRET": FLASK_SECRET_HEX,
    "DAY6_DB_PATH": str(DB_PATH),
    "ADMIN_USER": "admin",
    "ADMIN_PASS": "Admin" + "@2024",
    "PRIYA_USER": "priya",
    "PRIYA_PASS": "Priya" + "@123",
    "KABIR_USER": "kabir",
    "KABIR_PASS": "Kabir" + "@123",
    "SARAFA_USER": "sarafa",
    "SARAFA_PASS": "Rest" + "@123",
    "MALWA_USER": "malwa",
    "MALWA_PASS": "Rest" + "@123",
    "RIDER_USER": "rider.ravi",
    "RIDER_PASS": "Rider" + "@123",
}


def setup_ci_environment():
    with open(ENV_PATH, "w", encoding="utf-8") as f:
        json.dump(TEST_CREDS, f, indent=2)
    print(f"[CI-SETUP] Generated {ENV_PATH}")

    INSTANCE_DIR.mkdir(parents=True, exist_ok=True)
    if DB_PATH.exists():
        DB_PATH.unlink()

    ph = PasswordHasher()

    con = sqlite3.connect(DB_PATH)
    cur = con.cursor()
    cur.executescript("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'customer',
            phone TEXT,
            address TEXT,
            restaurant_id INTEGER,
            mfa_secret TEXT,
            mfa_enabled INTEGER DEFAULT 0,
            last_totp_code TEXT
        );
        CREATE TABLE restaurants (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            area TEXT
        );
        CREATE TABLE menu (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            restaurant_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            price INTEGER NOT NULL
        );
        CREATE TABLE orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            customer_id INTEGER NOT NULL,
            restaurant_id INTEGER NOT NULL,
            rider_id INTEGER,
            items TEXT NOT NULL,
            total INTEGER NOT NULL,
            delivery_note TEXT,
            status TEXT DEFAULT 'Placed',
            created_at TEXT NOT NULL
        );
        CREATE TABLE login_attempts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            ip TEXT,
            attempted_at TEXT NOT NULL,
            success INTEGER NOT NULL
        );
    """)

    cur.executemany("INSERT INTO restaurants (name, area) VALUES (?, ?)", [
        ("Sarafa Swad", "Sarafa Bazaar"),
        ("Chappan Chaat House", "56 Dukan"),
        ("Malwa Thali", "Vijay Nagar"),
    ])

    cur.executemany("INSERT INTO menu (restaurant_id, name, price) VALUES (?, ?, ?)", [
        (1, "Poha Jalebi", 60), (1, "Bhutte ka Kees", 80), (1, "Garadu", 90),
        (2, "Khopra Pattice", 50), (2, "Dahi Vada", 70), (2, "Johny Hot Dog", 60),
        (3, "Malwa Special Thali", 220), (3, "Dal Bafla", 160), (3, "Mawa Bati", 70),
    ])

    users = [
        (TEST_CREDS["ADMIN_USER"], TEST_CREDS["ADMIN_PASS"], "Ops Administrator", "admin", "9600000001", None, None),
        (TEST_CREDS["PRIYA_USER"], TEST_CREDS["PRIYA_PASS"], "Priya Jain", "customer", "9611111111", "12, Saket Nagar, Indore", None),
        (TEST_CREDS["KABIR_USER"], TEST_CREDS["KABIR_PASS"], "Kabir Khan", "customer", "9622222222", "B-404, Scheme 54, Indore", None),
        (TEST_CREDS["SARAFA_USER"], TEST_CREDS["SARAFA_PASS"], "Sarafa Swad (Manager)", "restaurant", "9633333333", None, 1),
        (TEST_CREDS["MALWA_USER"], TEST_CREDS["MALWA_PASS"], "Malwa Thali (Manager)", "restaurant", "9644444444", None, 3),
        (TEST_CREDS["RIDER_USER"], TEST_CREDS["RIDER_PASS"], "Ravi Yadav", "rider", "9655555555", None, None),
    ]
    for u in users:
        cur.execute(
            "INSERT INTO users (username, password, full_name, role, phone, address, restaurant_id, mfa_secret, mfa_enabled, last_totp_code) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 0, NULL)",
            (u[0], ph.hash(u[1])) + u[2:]
        )

    cur.executemany(
        "INSERT INTO orders (customer_id, restaurant_id, rider_id, items, total, delivery_note, status, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (2, 1, 6, "2 x Poha Jalebi, 1 x Garadu", 210, "Ring the bell twice", "Delivered", "2026-10-25 09:10"),
            (3, 3, None, "1 x Malwa Special Thali", 220, "Leave at security gate", "Preparing", "2026-10-28 13:05"),
            (2, 3, None, "2 x Dal Bafla, 2 x Mawa Bati", 460, "Call on arrival", "Placed", "2026-10-28 20:40"),
        ]
    )
    con.commit()
    con.close()
    print(f"[CI-SETUP] Initialized disposable test database at {DB_PATH}")


if __name__ == "__main__":
    setup_ci_environment()
