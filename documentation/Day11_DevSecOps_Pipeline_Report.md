# DabbaDash Day 11: DevSecOps Security Pipeline Automation Report

**Group:** G3 DabbaDash  
**Repository:** `G3_DabbaDash_Orders`  
**Workflow:** `.github/workflows/security.yml`  
**Status:** Implemented and Verified Locally

---

## 1. Architecture & Components Implemented

| Component | File Path | Purpose |
|---|---|---|
| **GitHub Actions Workflow** | `.github/workflows/security.yml` | End-to-end DevSecOps CI/CD pipeline (SAST, SCA, Secrets, Unit Tests, API Security Tests, Live Fuzzer, OWASP ZAP DAST, Quality Gate, Trend Tracking, 90-Day Artifacts). |
| **Custom Semgrep Rules** | `.semgrep/dabbadash.yml` | Detects unsafe Jinja2 `render_template_string` / `| safe` (CWE-79), SQL string concatenation (CWE-89), MD5 password hashing (CWE-328), and unsigned Base64 tokens (CWE-345). |
| **CI Test Provisioner** | `tools/setup_ci_test_env.py` | Generates isolated `instance/day6_test.db` and runtime-derived `day6_test_env.json` so CI and local tests never alter production `orders.db` or commit static secrets. |
| **CI Server Runner** | `tools/run_ci_server.py` | Boots DabbaDash on `127.0.0.1:5050` against `instance/day6_test.db` without modifying `app.py`. |
| **Consolidated Report Parser & Gate** | `tools/report_parser.py` | Validates and normalizes JSON outputs from Bandit, Semgrep, `pip-audit`, Gitleaks, OWASP ZAP, and `api_fuzzer.py`; redacts secrets; de-duplicates; enforces `--fail-on P1` (exit `0` pass, `1` fail, `2` validation error). |
| **Historical Trend Tracker** | `tools/trend.py` | Extracts 7-character commit SHA, validates `plan.csv` headers, and logs unique rows to `trend.csv`. |
| **Pytest Shared Config** | `tests/conftest.py` | Automatically loads `day6_test_env.json` and `instance/day6_test.db` when provisioned. |
| **Unit Tests** | `tools/tests/test_report_parser.py`, `tools/tests/test_api_fuzzer.py` | Regression tests covering all 6 report schemas, secret redaction, exit codes (`0`/`1`/`2`), scope guard, and HTTP 500 fuzzing detection. |

---

## 2. Safety Constraints Respected

- **Zero modification to `app.py`:** Application code was left untouched (`git diff app.py` is empty).
- **Zero modification to production DB:** `orders.db` stays completely clean (`git diff orders.db` is empty); tests run against `instance/day6_test.db`.
- **No plaintext test secrets committed:** `setup_ci_test_env.py` derives test secret keys dynamically at runtime and writes `day6_test_env.json` (git-ignored).

---

## 3. Local Verification Results

1. **Tool & Parser Unit Tests (`tools/tests`):**
   - `python3 -m unittest discover -s tools/tests -v` — **13/13 tests PASSED** (9 parser/trend tests + 4 fuzzer tests).
2. **Day 6 API Security Suite (`tests/test_api_security.py`):**
   - `python3 tools/setup_ci_test_env.py` + `pytest tests/test_api_security.py -v` — **10/10 tests PASSED**.
3. **Bandit Static Analysis (`bandit -r app.py tools/ --exclude tools/tests`):**
   - **0 findings** across `app.py` and `tools/`.
4. **Semgrep SAST (`p/python`, `p/flask`, `.semgrep/dabbadash.yml`):**
   - Clean codebase: **0 findings** across 155 rules.
   - Verified `jinja2-unescaped-user-input` rule fires `ERROR` (Blocking) when `render_template_string(..., | safe)` is introduced.
5. **pip-audit (`pip-audit -r requirements.txt`):**
   - **0 known vulnerabilities** found across all pinned dependencies.

---

## 4. How to Run the Security Gate Demonstration on GitHub PR (Step 5)

Follow these steps to demonstrate the GitHub Actions Security Gate blocking vulnerable code and passing clean code:

1. **Push baseline to `main`:**
   ```bash
   git add .
   git commit -m "Day 11: Implement hardened DevSecOps security pipeline"
   git push origin main
   ```
2. **Create a test branch with an intentional XSS/SSTI bug (`| safe`):**
   ```bash
   git checkout -b test-gate-failure
   ```
   Temporarily add `render_template_string` import and this route in `app.py`:
   ```python
   @app.route('/vulnerable-test-preview')
   def test_vulnerable_preview():
       user_input = request.args.get('name', 'Guest')
       template = "<h3>Welcome {{ name | safe }}</h3>"
       return render_template_string(template, name=user_input)
   ```
   Commit and push:
   ```bash
   git add app.py
   git commit -m "Test: Re-introduce unsafe Jinja2 |safe user input rendering"
   git push -u origin test-gate-failure
   ```
3. **Open a Pull Request on GitHub (`test-gate-failure` -> `main`):**
   - Semgrep detects `jinja2-unescaped-user-input` (`ERROR` -> `P1`).
   - `tools/report_parser.py --fail-on P1` exits with code **1**.
   - GitHub PR check turns **RED** and blocks merge.
4. **Revert and re-verify PASS:**
   ```bash
   git revert HEAD --no-edit
   git push origin test-gate-failure
   ```
   - `tools/report_parser.py --fail-on P1` finds `0` P1 issues and exits with code **0**.
   - GitHub PR check turns **GREEN**.
   - Close the Pull Request without merging.
