"""
analyzer.py
───────────
Credential Stuffing Analyzer for a crypto exchange environment.

Ingests login attempt logs and identifies:
  1. IP Spray               → API4:2023  Unrestricted Resource Consumption
  2. Credential Stuffing    → API4:2023  Unrestricted Resource Consumption
  3. Account Takeover (ATO) → API2:2023  Broken Authentication

Each IP is assigned a 0–100 composite risk score.
"""

import json
import os
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Optional


from dummy_data import generate_login_logs

try:
    from rich.console import Console
    from rich.table   import Table
    from rich.panel   import Panel
    from rich.text    import Text
    from rich         import box
    HAS_RICH = True
except ImportError:
    HAS_RICH = False


# ─── OWASP Reference Map ───────────────────────────────────────────────────────
OWASP = {
    "API2:2023": {
        "title": "Broken Authentication",
        "url":   "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/",
    },
    "API4:2023": {
        "title": "Unrestricted Resource Consumption",
        "url":   "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/",
    },
}

HIGH_RISK_COUNTRIES = {"RU", "CN", "KP", "UA", "NG"}

# Risk score component weights (sum = 100)
WEIGHTS = {
    "failure_rate":       30,
    "attempt_volume":     20,
    "user_diversity":     15,
    "ip_diversity":       15,
    "geo_anomaly":        10,
    "success_after_fail": 10,
}


# ═══════════════════════════════════════════════════════════════════════════════
# Risk Scorer
# ═══════════════════════════════════════════════════════════════════════════════

def _clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, v))


def risk_label(score: int) -> str:
    if score >= 75: return "CRITICAL"
    if score >= 50: return "HIGH"
    if score >= 25: return "MEDIUM"
    return "LOW"


def score_ip(ip: str, attempts: List[Dict], all_logs: Optional[List[Dict]] = None) -> Dict:
    """Compute a 0–100 risk score for an IP and explain each contributing factor."""
    total     = len(attempts)
    failures  = sum(1 for a in attempts if not a["success"])
    successes = sum(1 for a in attempts if a["success"])
    users_hit = len({a["email"] for a in attempts})
    countries = {a["country"] for a in attempts}
    risky_geo = bool(countries & HIGH_RISK_COUNTRIES)

    # Detect success immediately after a burst of failures
    sorted_recs = sorted(attempts, key=lambda x: x["timestamp"])
    ato_signal  = False
    window: List[Dict] = []
    for rec in sorted_recs:
        window.append(rec)
        if len(window) > 5:
            window.pop(0)
        if rec["success"] and sum(1 for w in window[:-1] if not w["success"]) >= 3:
            ato_signal = True

    c_failure_rate   = _clamp(failures / max(total, 1))
    c_volume         = _clamp(total / 50)
    c_user_diversity = _clamp(users_hit / 15)
    c_ip_diversity   = 0.0
    c_geo            = 1.0 if risky_geo else 0.0
    c_ato            = 1.0 if ato_signal else 0.0

    if all_logs:
        targeted_users = {a["email"] for a in attempts}
        if targeted_users:
            peer_ip_counts = []
            for user in targeted_users:
                user_ips = {log["ip"] for log in all_logs if log["email"] == user}
                peer_ip_counts.append(max(len(user_ips) - 1, 0))
            c_ip_diversity = _clamp((sum(peer_ip_counts) / len(peer_ip_counts)) / 5)

    raw = (
        c_failure_rate   * WEIGHTS["failure_rate"]
      + c_volume         * WEIGHTS["attempt_volume"]
      + c_user_diversity * WEIGHTS["user_diversity"]
      + c_ip_diversity   * WEIGHTS["ip_diversity"]
      + c_geo            * WEIGHTS["geo_anomaly"]
      + c_ato            * WEIGHTS["success_after_fail"]
    )
    score = min(100, round(raw))

    return {
        "ip":             ip,
        "total_attempts": total,
        "failures":       failures,
        "successes":      successes,
        "unique_users":   users_hit,
        "countries":      list(countries),
        "ato_signal":     ato_signal,
        "risk_score":     score,
        "risk_label":     risk_label(score),
        "factors": {
            "failure_rate":       round(c_failure_rate   * WEIGHTS["failure_rate"], 1),
            "attempt_volume":     round(c_volume         * WEIGHTS["attempt_volume"], 1),
            "user_diversity":     round(c_user_diversity * WEIGHTS["user_diversity"], 1),
            "ip_diversity":       round(c_ip_diversity   * WEIGHTS["ip_diversity"], 1),
            "geo_anomaly":        round(c_geo            * WEIGHTS["geo_anomaly"], 1),
            "success_after_fail": round(c_ato            * WEIGHTS["success_after_fail"], 1),
        },
    }


# ═══════════════════════════════════════════════════════════════════════════════
# Analyzer
# ═══════════════════════════════════════════════════════════════════════════════

class CredentialStuffingAnalyzer:
    SPRAY_IP_FAIL_THRESHOLD    = 10
    SPRAY_USER_THRESHOLD       = 5
    STUFFING_ATTEMPT_THRESHOLD = 8
    ATO_FAILURE_WINDOW         = 4

    def __init__(self, logs: List[Dict]):
        self.logs     = logs
        self.findings = []

    # ── 1. IP Spray ────────────────────────────────────────────────────────────
    def detect_ip_spray(self) -> List[Dict]:
        ip_data: Dict[str, list] = defaultdict(list)
        for log in self.logs:
            ip_data[log["ip"]].append(log)

        results = []
        for ip, recs in ip_data.items():
            failures     = [r for r in recs if not r["success"]]
            unique_users = {r["email"] for r in failures}

            if len(failures) >= self.SPRAY_IP_FAIL_THRESHOLD and \
               len(unique_users) >= self.SPRAY_USER_THRESHOLD:

                scored = score_ip(ip, recs, self.logs)
                finding = {
                    "finding_id":    f"SPR-{ip.replace('.','_')}",
                    "type":          "ip_spray",
                    "severity":      risk_label(scored["risk_score"]),
                    "owasp":         "API4:2023",
                    "owasp_title":   OWASP["API4:2023"]["title"],
                    "owasp_url":     OWASP["API4:2023"]["url"],
                    "description":   (
                        f"IP {ip} made {len(failures)} failed attempts "
                        f"against {len(unique_users)} unique accounts."
                    ),
                    "risk_score":    scored["risk_score"],
                    "risk_label":    scored["risk_label"],
                    "attacker_ip":   ip,
                    "unique_users":  len(unique_users),
                    "top_targets":   list(unique_users)[:5],
                    "countries":     scored["countries"],
                    "score_factors": scored["factors"],
                    "remediation": [
                        "Block or rate-limit IPs with ≥ 10 distinct-user failures per hour.",
                        "Deploy IP reputation feed (e.g. AbuseIPDB, Cloudflare Threat Intel).",
                        "Enable MFA enforcement for all exchange accounts.",
                        "Add CAPTCHA on /auth/login after 3 consecutive failures.",
                    ],
                }
                results.append(finding)
                self.findings.append(finding)
        return results

    # ── 2. Credential Stuffing ─────────────────────────────────────────────────
    def detect_credential_stuffing(self) -> List[Dict]:
        user_data: Dict[str, list] = defaultdict(list)
        for log in self.logs:
            user_data[log["email"]].append(log)

        results = []
        for email, recs in user_data.items():
            ips_tried = {r["ip"] for r in recs if not r["success"]}
            failures  = [r for r in recs if not r["success"]]

            if len(failures) >= self.STUFFING_ATTEMPT_THRESHOLD and len(ips_tried) >= 2:
                compromised = any(r["success"] for r in recs)
                finding = {
                    "finding_id":   f"CS-{email[:12].replace('@','_').replace('.','_')}",
                    "type":         "credential_stuffing",
                    "severity":     "CRITICAL" if compromised else "HIGH",
                    "owasp":        "API4:2023",
                    "owasp_title":  OWASP["API4:2023"]["title"],
                    "owasp_url":    OWASP["API4:2023"]["url"],
                    "description":  (
                        f"Account '{email}' targeted from {len(ips_tried)} IPs, "
                        f"{len(failures)} failures."
                        + (" ⚠ SUCCESS RECORDED — possible ATO!" if compromised else "")
                    ),
                    "target_email": email,
                    "distinct_ips": len(ips_tried),
                    "fail_count":   len(failures),
                    "compromised":  compromised,
                    "mfa_active":   any(r.get("mfa_used") for r in recs),
                    "remediation": [
                        "Force password reset for the targeted account immediately.",
                        "Invalidate all active sessions for this user.",
                        "Enable adaptive MFA triggered by unusual login geography.",
                        "Cross-reference email against HaveIBeenPwned breach database.",
                        "Enrich login events with device fingerprinting.",
                    ],
                }
                results.append(finding)
                self.findings.append(finding)
        return results

    # ── 3. Account Takeover ────────────────────────────────────────────────────
    def detect_account_takeover(self) -> List[Dict]:
        user_timeline: Dict[str, list] = defaultdict(list)
        for log in self.logs:
            user_timeline[log["email"]].append(log)

        results   = []
        seen_ids  = set()

        for email, recs in user_timeline.items():
            sorted_recs = sorted(recs, key=lambda x: x["timestamp"])
            window: List[Dict] = []

            for rec in sorted_recs:
                window.append(rec)
                if len(window) > 10:
                    window.pop(0)

                if rec["success"]:
                    pre_fail = sum(1 for w in window[:-1] if not w["success"])
                    if pre_fail >= self.ATO_FAILURE_WINDOW and not rec.get("mfa_used"):
                        fid = f"ATO-{email[:12].replace('@','_').replace('.','_')}"
                        if fid not in seen_ids:
                            seen_ids.add(fid)
                            finding = {
                                "finding_id":       fid,
                                "type":             "account_takeover",
                                "severity":         "CRITICAL",
                                "owasp":            "API2:2023",
                                "owasp_title":      OWASP["API2:2023"]["title"],
                                "owasp_url":        OWASP["API2:2023"]["url"],
                                "description":      (
                                    f"Account '{email}' shows {pre_fail} failures "
                                    f"followed by a success without MFA — high-confidence ATO."
                                ),
                                "target_email":     email,
                                "failures_before":  pre_fail,
                                "success_timestamp":rec["timestamp"],
                                "success_ip":       rec["ip"],
                                "success_country":  rec["country"],
                                "mfa_used":         False,
                                "remediation": [
                                    "IMMEDIATELY lock the account and notify user via out-of-band channel.",
                                    "Revoke all API keys and active sessions.",
                                    "Escalate to fraud team — review recent withdrawals and trades.",
                                    "Mandate MFA re-enrolment before restoring account access.",
                                    "File SAR (Suspicious Activity Report) if regulated exchange.",
                                ],
                            }
                            results.append(finding)
                            self.findings.append(finding)
        return results

    # ── IP Risk Scoreboard ─────────────────────────────────────────────────────
    def ip_risk_scoreboard(self, top_n: int = 10) -> List[Dict]:
        ip_data: Dict[str, list] = defaultdict(list)
        for log in self.logs:
            ip_data[log["ip"]].append(log)

        scored = [score_ip(ip, recs, self.logs) for ip, recs in ip_data.items() if len(recs) >= 3]
        return sorted(scored, key=lambda x: x["risk_score"], reverse=True)[:top_n]

    # ── Run All ────────────────────────────────────────────────────────────────
    def run(self) -> Dict:
        spray    = self.detect_ip_spray()
        stuffing = self.detect_credential_stuffing()
        ato      = self.detect_account_takeover()
        board    = self.ip_risk_scoreboard()

        return {
            "meta": {
                "tool":          "Credential Stuffing Analyzer",
                "version":       "1.0.0",
                "logs_analysed": len(self.logs),
                "run_at":        datetime.utcnow().isoformat() + "Z",
            },
            "summary": {
                "total_findings":          len(self.findings),
                "ip_spray_findings":       len(spray),
                "credential_stuffing":     len(stuffing),
                "account_takeover_events": len(ato),
                "critical": sum(1 for f in self.findings if f["severity"] == "CRITICAL"),
                "high":     sum(1 for f in self.findings if f["severity"] == "HIGH"),
            },
            "findings": {
                "ip_spray":           spray,
                "credential_stuffing":stuffing,
                "account_takeover":   ato,
            },
            "ip_risk_scoreboard": board,
        }


# ═══════════════════════════════════════════════════════════════════════════════
# CLI Reporter
# ═══════════════════════════════════════════════════════════════════════════════

SEVERITY_STYLE = {
    "CRITICAL": "bold red",
    "HIGH":     "bold yellow",
    "MEDIUM":   "cyan",
    "LOW":      "green",
}


def _risk_bar(score: int, width: int = 20) -> str:
    filled = int(score / 100 * width)
    return "█" * filled + "░" * (width - filled)


def print_rich_report(report: Dict):
    console = Console()
    console.print(Panel.fit(
        "[bold cyan]Credential Stuffing Analyzer[/bold cyan]\n"
        f"[dim]{report['meta']['run_at']}[/dim]",
        border_style="cyan",
    ))
    s = report["summary"]
    console.print(
        f"\n[bold]Logs analysed:[/bold] {report['meta']['logs_analysed']}   "
        f"[bold]Findings:[/bold] {s['total_findings']}   "
        f"[bold red]CRITICAL: {s['critical']}[/bold red]   "
        f"[bold yellow]HIGH: {s['high']}[/bold yellow]\n"
    )

    # IP Risk Scoreboard
    board = report["ip_risk_scoreboard"]
    if board:
        t = Table(title="[bold]IP Risk Scoreboard (Top 10)[/bold]",
                  box=box.ROUNDED, show_lines=True, header_style="bold blue")
        t.add_column("IP",           width=18)
        t.add_column("Score",        width=7)
        t.add_column("Risk Bar",     width=22)
        t.add_column("Label",        width=10)
        t.add_column("Attempts",     width=10)
        t.add_column("Failures",     width=10)
        t.add_column("Users",        width=7)
        t.add_column("ATO")

        for e in board:
            style = SEVERITY_STYLE.get(e["risk_label"], "white")
            t.add_row(
                e["ip"],
                str(e["risk_score"]),
                Text(_risk_bar(e["risk_score"]), style=style),
                Text(e["risk_label"], style=style),
                str(e["total_attempts"]),
                str(e["failures"]),
                str(e["unique_users"]),
                Text("⚠ YES", style="bold red") if e["ato_signal"] else Text("—", style="dim"),
            )
        console.print(t)

    # Findings tables
    for category, findings in report["findings"].items():
        if not findings:
            continue
        t = Table(
            title=f"[bold]{category.replace('_', ' ').upper()}[/bold]",
            box=box.ROUNDED, show_lines=True, header_style="bold magenta",
        )
        t.add_column("Finding ID",  width=24)
        t.add_column("Severity",    width=10)
        t.add_column("OWASP",       width=12)
        t.add_column("Description")

        for f in findings:
            t.add_row(
                f["finding_id"],
                Text(f["severity"], style=SEVERITY_STYLE.get(f["severity"], "white")),
                f["owasp"],
                f["description"],
            )
        console.print(t)

        console.print(Panel(
            "\n".join(f"  • {r}" for r in findings[0]["remediation"]),
            title=f"[green]Remediation — {findings[0]['owasp_title']}[/green]",
            border_style="green",
        ))


def print_plain_report(report: Dict):
    print("=" * 70)
    print(f"  Credential Stuffing Analyzer — {report['meta']['run_at']}")
    print("=" * 70)
    s = report["summary"]
    print(f"Logs analysed : {report['meta']['logs_analysed']}")
    print(f"Total findings: {s['total_findings']} (CRITICAL: {s['critical']}, HIGH: {s['high']})")

    print("\n── IP RISK SCOREBOARD ──")
    for e in report["ip_risk_scoreboard"]:
        print(f"  [{e['risk_label']:8}] {e['ip']:20}  score={e['risk_score']:3}  "
              f"attempts={e['total_attempts']:4}  users={e['unique_users']:3}  "
              f"ATO={'YES' if e['ato_signal'] else 'no'}")

    for category, findings in report["findings"].items():
        if not findings:
            continue
        print(f"\n── {category.upper()} ──")
        for f in findings:
            print(f"  [{f['severity']}] {f['finding_id']}: {f['description']}")
            print(f"  OWASP: {f['owasp']} — {f['owasp_url']}\n")


# ═══════════════════════════════════════════════════════════════════════════════
# Entry Point
# ═══════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    print("Generating login logs …")
    logs     = generate_login_logs(500)
    analyzer = CredentialStuffingAnalyzer(logs)
    report   = analyzer.run()

    if HAS_RICH:
        print_rich_report(report)
    else:
        print_plain_report(report)

    out = os.path.join(os.path.dirname(__file__), "credential_stuffing_report.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w") as fh:
        json.dump(report, fh, indent=2)
    print(f"\n✓ JSON report saved → {out}")
