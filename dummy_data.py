"""
dummy_data.py
─────────────
Generates synthetic login attempt logs for a fictional crypto exchange.
Used by the analyzer to simulate realistic credential attack traffic.

Attack patterns injected:
  • Credential stuffing — real-looking user+pass combos, many IPs  → OWASP API4:2023
  • Password spray — same password, many users, slow cadence        → OWASP API4:2023
  • Account takeover — success after a burst of failures            → OWASP API2:2023
"""

import random
import uuid
from datetime import datetime, timedelta
from typing import List, Dict, Optional

REAL_PASSWORDS = [
    "Password123!", "Qwerty@2023", "Crypto$afe1", "Letmein#99",
    "VaultX2024!", "Admin@123",   "Satoshi!BTC", "1qaz!QAZ",
]

USER_AGENTS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5) AppleWebKit/537.36",
    "python-requests/2.31.0",
    "curl/8.1.2",
    "PostmanRuntime/7.33.0",
    "Go-http-client/1.1",
    "axios/1.4.0",
]

COUNTRIES     = ["US", "GB", "DE", "NG", "RU", "CN", "BR", "IN", "UA", "KP"]
HIGH_RISK_GEO = ["RU", "CN", "KP", "UA", "NG"]


def _random_ip(suspicious: bool = False) -> str:
    if suspicious:
        prefixes = ["185.220", "45.142", "198.144", "103.251"]
        return f"{random.choice(prefixes)}.{random.randint(1,254)}.{random.randint(1,254)}"
    return f"{random.randint(10,220)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


def _build_log_record(
    log_id: str,
    timestamp: datetime,
    ip: str,
    email: str,
    password_hint: str,
    success: bool,
    user_agent: str,
    country: str,
    mfa_used: bool,
    attack_type: Optional[str],
    owasp_ref: Optional[str],
) -> Dict:
    return {
        "log_id": log_id,
        "timestamp": timestamp.isoformat() + "Z",
        "ip": ip,
        "email": email,
        "password_hint": password_hint,
        "success": success,
        "user_agent": user_agent,
        "country": country,
        "mfa_used": mfa_used,
        "attack_type": attack_type,
        "owasp_ref": owasp_ref,
    }


def generate_login_logs(n: int = 400) -> List[Dict]:
    """Return n synthetic login attempt records with injected attack patterns."""
    logs         = []
    legit_users  = [f"trader_{uuid.uuid4().hex[:5]}@vaultx.io" for _ in range(40)]
    attacker_ips = [_random_ip(suspicious=True) for _ in range(8)]
    now          = datetime.utcnow()
    i = 0

    while len(logs) < n:
        roll = random.random()

        # Credential Stuffing — 20 %
        if roll < 0.20:
            logs.append(_build_log_record(
                log_id=f"AUTH-{i:05d}",
                timestamp=now - timedelta(minutes=random.randint(0, 1440)),
                ip=random.choice(attacker_ips),
                email=random.choice(legit_users),
                password_hint=random.choice(REAL_PASSWORDS),
                success=random.random() < 0.08,
                user_agent=random.choice(["python-requests/2.31.0", "Go-http-client/1.1"]),
                country=random.choice(HIGH_RISK_GEO),
                mfa_used=False,
                attack_type="credential_stuffing",
                owasp_ref="API4:2023",
            ))
            i += 1

        # Password Spray — 15 %
        elif roll < 0.35:
            spray_ip  = random.choice(attacker_ips)
            spray_pwd = random.choice(REAL_PASSWORDS)
            spray_size = min(random.randint(10, 30), n - len(logs))
            for spray_idx in range(spray_size):
                logs.append(_build_log_record(
                    log_id=f"AUTH-{i:05d}-SP-{spray_idx:02d}",
                    timestamp=now - timedelta(minutes=random.randint(0, 60)),
                    ip=spray_ip,
                    email=random.choice(legit_users),
                    password_hint=spray_pwd,
                    success=False,
                    user_agent="python-requests/2.31.0",
                    country=random.choice(HIGH_RISK_GEO),
                    mfa_used=False,
                    attack_type="password_spray",
                    owasp_ref="API4:2023",
                ))
                i += 1

        # Account Takeover — 3 %
        elif roll < 0.38:
            ato_email = random.choice(legit_users)
            ato_ip = random.choice(attacker_ips)
            base_time = now - timedelta(minutes=random.randint(0, 240))
            burst_size = min(random.randint(4, 6) + 1, n - len(logs))
            for burst_idx in range(burst_size):
                success = burst_idx == burst_size - 1
                logs.append(_build_log_record(
                    log_id=f"AUTH-{i:05d}-ATO-{burst_idx:02d}",
                    timestamp=base_time + timedelta(seconds=burst_idx * 20),
                    ip=ato_ip,
                    email=ato_email,
                    password_hint=random.choice(REAL_PASSWORDS),
                    success=success,
                    user_agent="python-requests/2.31.0",
                    country="RU",
                    mfa_used=False,
                    attack_type="account_takeover",
                    owasp_ref="API2:2023",
                ))
                i += 1

        # Legitimate Login
        else:
            logs.append(_build_log_record(
                log_id=f"AUTH-{i:05d}",
                timestamp=now - timedelta(minutes=random.randint(0, 1440)),
                ip=_random_ip(),
                email=random.choice(legit_users),
                password_hint="***",
                success=random.random() < 0.92,
                user_agent=random.choice(USER_AGENTS),
                country=random.choice(["US", "GB", "DE", "IN", "BR"]),
                mfa_used=random.random() < 0.6,
                attack_type=None,
                owasp_ref=None,
            ))
            i += 1

    return logs[:n]


if __name__ == "__main__":
    import json
    logs = generate_login_logs(100)
    print(f"Generated {len(logs)} login log records")
    print("Sample:", json.dumps(logs[0], indent=2))
