"""
Day 13 Zero Trust Control Verification Tests (Step-Up Re-Authentication)
"""

import logging
from datetime import datetime
import pytest
from tests.test_api_security import load_app_module


@pytest.fixture(scope="module")
def zt_app():
    return load_app_module("hardened")


def test_step_up_reauth_blocks_stale_session_and_logs(zt_app, caplog):
    client = zt_app.app.test_client()
    caplog.set_level(logging.INFO, logger="auth")

    # 1. Fresh admin session (auth_time within 5 mins) -> /admin returns 200 OK
    with client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["_last_active"] = datetime.now().timestamp()
        sess["auth_time"] = datetime.now().timestamp()
        sess["_csrf_token"] = "zt_csrf_token_test"

    res_fresh = client.get("/admin")
    assert res_fresh.status_code == 200, f"Fresh admin session should succeed, got {res_fresh.status_code}"

    # 2. Stale admin session (auth_time 10 mins old > 300s) -> redirected to /reauth and logged
    stale_ts = datetime.now().timestamp() - 600
    with client.session_transaction() as sess:
        sess["auth_time"] = stale_ts

    caplog.clear()
    res_stale = client.get("/admin")
    assert res_stale.status_code == 302
    assert "/reauth" in res_stale.headers["Location"]
    assert any("STEP_UP_REQUIRED" in r.message for r in caplog.records)

    # 3. Wrong password on /reauth -> rejected & logged, /admin remains blocked
    caplog.clear()
    res_bad = client.post("/reauth", data={"csrf_token": "zt_csrf_token_test", "password": "WrongPassword"})
    assert res_bad.status_code == 200
    assert b"Step-up verification failed" in res_bad.data
    assert any("STEP_UP_FAILED" in r.message for r in caplog.records)

    res_still_stale = client.get("/admin")
    assert res_still_stale.status_code == 302
    assert "/reauth" in res_still_stale.headers["Location"]

    # 4. Correct password on /reauth -> refreshes auth_time, logs STEP_UP_SUCCESS, redirects to /admin -> 200 OK
    caplog.clear()
    res_ok = client.post("/reauth", data={"csrf_token": "zt_csrf_token_test", "password": "Admin@2024"})
    assert res_ok.status_code == 302
    assert res_ok.headers["Location"].endswith("/admin")
    assert any("STEP_UP_SUCCESS" in r.message for r in caplog.records)

    res_unlocked = client.get("/admin")
    assert res_unlocked.status_code == 200
