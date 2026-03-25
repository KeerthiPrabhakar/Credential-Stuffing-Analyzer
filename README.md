# Credential Stuffing Analyzer

Ingests crypto exchange login logs, identifies IP and user-level attack patterns, and assigns a risk score to each suspicious IP. All findings are tagged to the [OWASP API Security Top 10 (2023)](https://owasp.org/www-project-api-security/).

---

## Project Structure

```
Credential-Stuffing-Analyzer/
├── analyzer.py                      # Detection engine and CLI reporter
├── dummy_data.py                    # Synthetic login log generator
├── credential_stuffing_report.json  # JSON output written at runtime
├── test_analyzer.py                 # Basic regression checks
├── .gitignore
└── README.md
```

---

## Setup (macOS)

```bash
# 1. Create and activate a virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 2. Install dependencies
pip install rich
```

---

## Usage

```bash
python3 analyzer.py
```

Output is printed to the terminal and saved to `credential_stuffing_report.json`.

---

## Detections

| Detection | Description | OWASP Reference | Severity |
|-----------|-------------|-----------------|----------|
| **IP Spray** | One IP targeting many user accounts with repeated failures — indicates automated password spraying | [API4:2023 — Unrestricted Resource Consumption](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/) | HIGH / CRITICAL |
| **Credential Stuffing** | Multiple IPs targeting the same account — indicates distributed credential stuffing from breach data | [API4:2023 — Unrestricted Resource Consumption](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/) | HIGH / CRITICAL |
| **Account Takeover (ATO)** | Successful login immediately following a burst of failures with no MFA — high-confidence account compromise | [API2:2023 — Broken Authentication](https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/) | CRITICAL |

---

## Detection Thresholds

Thresholds are defined as class constants in `CredentialStuffingAnalyzer` and can be adjusted without changing detection logic.

| Constant | Default | Description |
|----------|---------|-------------|
| `SPRAY_IP_FAIL_THRESHOLD` | `10` | Minimum failures from one IP to trigger spray detection |
| `SPRAY_USER_THRESHOLD` | `5` | Minimum unique users targeted to confirm spray pattern |
| `STUFFING_ATTEMPT_THRESHOLD` | `8` | Minimum failures per account across any IPs |
| `ATO_FAILURE_WINDOW` | `4` | Minimum failures before a success to flag as ATO |

---

## Risk Scoring

Each IP receives a composite risk score from **0 to 100** based on weighted factors.

| Factor | Weight | Description |
|--------|--------|-------------|
| Failure rate | 30 | Proportion of failed attempts |
| Attempt volume | 20 | Raw number of attempts (capped at 50) |
| User diversity | 15 | Number of unique accounts targeted |
| IP diversity | 15 | Number of distinct IPs (per-IP score = 0) |
| Geo anomaly | 10 | Presence of high-risk country codes (RU, CN, KP, UA, NG) |
| Success after failure | 10 | Success recorded after 3+ consecutive failures |

**Risk labels:**

| Score | Label |
|-------|-------|
| 75–100 | CRITICAL |
| 50–74 | HIGH |
| 25–49 | MEDIUM |
| 0–24 | LOW |

---

## Dummy Data

`dummy_data.py` generates synthetic VaultX crypto exchange login logs. Attack mix:

| Pattern | Share | OWASP |
|---------|-------|-------|
| Credential stuffing | ~20 % | API4:2023 |
| Password spray | ~15 % | API4:2023 |
| Account takeover | ~3 % | API2:2023 |
| Legitimate logins | ~62 % | — |

Forty synthetic trader accounts (`trader_XXXXX@vaultx.io`) and eight attacker IPs across high-risk CIDR ranges are used.

---

## Output

The JSON report written to `credential_stuffing_report.json` contains:

```json
{
  "meta": { "tool": "...", "logs_analysed": 500, "run_at": "..." },
  "summary": { "total_findings": 60, "critical": 60, "high": 0 },
  "findings": {
    "ip_spray": [...],
    "credential_stuffing": [...],
    "account_takeover": [...]
  },
  "ip_risk_scoreboard": [...]
}
```

Each finding includes `finding_id`, `severity`, `owasp`, `owasp_url`, `description`, and `remediation` steps.

The generator guarantees exactly the requested number of records, unique `log_id` values, and explicit ATO sequences with a failure burst before the success event.

---

## OWASP References

| ID | Title | URL |
|----|-------|-----|
| API2:2023 | Broken Authentication | https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/ |
| API4:2023 | Unrestricted Resource Consumption | https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/ |
