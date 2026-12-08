"""Rule-based threat fingerprinting, MITRE ATT&CK mapping, and risk scoring."""

from dataclasses import dataclass, asdict
import re
from typing import List


@dataclass
class DetectionRule:
    name: str
    category: str
    mitre_id: str
    mitre_name: str
    weight: int
    pattern: re.Pattern


RULES: List[DetectionRule] = [
    DetectionRule(
        name="SQL Injection Pattern",
        category="SQL Injection",
        mitre_id="T1190",
        mitre_name="Exploit Public-Facing Application",
        weight=45,
        pattern=re.compile(
            r"(\bunion\b\s+\bselect\b|\bdrop\b\s+\btable\b|\bor\b\s+1\s*=\s*1|"
            r"'\s*or\s*'|sleep\(\d+\)|benchmark\(|--\s*$|/\*.*\*/|information_schema)",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="Command Injection / Shell Payload",
        category="Command Injection",
        mitre_id="T1059",
        mitre_name="Command and Scripting Interpreter",
        weight=50,
        pattern=re.compile(
            r"(;\s*(cat|ls|id|whoami|uname|bash|sh|nc|python)\b|"
            r"(&&|\|\|)\s*(whoami|id|cat|wget|curl)|"
            r"/etc/passwd|/etc/shadow|\$\([^)]+\)|`[^`]+`|powershell\s+-)",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="Cross-Site Scripting (XSS)",
        category="XSS",
        mitre_id="T1059.007",
        mitre_name="JavaScript Execution",
        weight=35,
        pattern=re.compile(
            r"(<\s*script\b|on(error|load|click|mouseover)\s*=|javascript:|document\.cookie)",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="Path Traversal Probe",
        category="Path Traversal",
        mitre_id="T1083",
        mitre_name="File and Directory Discovery",
        weight=35,
        pattern=re.compile(r"(\.\./|\.\.\\|/windows/win\.ini|/proc/self)", re.IGNORECASE),
    ),
    DetectionRule(
        name="Automated Attack Scanner UA",
        category="Automated Reconnaissance",
        mitre_id="T1595",
        mitre_name="Active Scanning",
        weight=30,
        pattern=re.compile(
            r"(sqlmap|nikto|hydra|nmap|gobuster|dirbuster|wfuzz|ffuf|masscan|nuclei|"
            r"python-requests|curl/|zgrab)",
            re.IGNORECASE,
        ),
    ),
    DetectionRule(
        name="API Token / Credential Harvesting",
        category="Credential Harvesting",
        mitre_id="T1552",
        mitre_name="Unsecured Credentials",
        weight=30,
        pattern=re.compile(r"(AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{16,}|bearer\s+)", re.IGNORECASE),
    ),
]

PRIVILEGED_USERNAMES = {
    "admin", "root", "administrator", "sysadmin", "superuser",
    "postgres", "sa", "oracle", "ubuntu", "ec2-user", "jenkins",
}

WEAK_PASSWORDS = {
    "admin", "password", "123456", "12345678", "root", "toor",
    "admin123", "qwerty", "letmein", "pass", "1234", "welcome",
}


def score_to_threat(score: int) -> str:
    if score >= 80:
        return "Critical"
    if score >= 55:
        return "High"
    if score >= 30:
        return "Medium"
    return "Low"


def analyze_heuristics(
    username: str,
    password: str,
    user_agent: str,
    endpoint: str,
    prior_ip_attempts: int = 0,
) -> dict:
    """Evaluate an incoming honeypot interaction using deterministic security rules."""
    combined_input = f"{username} {password}"
    matched_rules = []
    mitre_ids = []
    categories = []
    score = 10  # baseline interaction score

    for rule in RULES:
        target = user_agent if rule.category == "Automated Reconnaissance" else combined_input
        if rule.pattern.search(target):
            matched_rules.append(rule.name)
            mitre_ids.append(f"{rule.mitre_id} ({rule.mitre_name})")
            categories.append(rule.category)
            score += rule.weight

    uname_lower = username.strip().lower()
    pwd_lower = password.strip().lower()

    if uname_lower in PRIVILEGED_USERNAMES:
        matched_rules.append("Privileged Account Targeting")
        mitre_ids.append("T1078 (Valid Accounts)")
        categories.append("Default/Privileged Credentials")
        score += 20

    if pwd_lower in WEAK_PASSWORDS or (uname_lower and uname_lower == pwd_lower):
        matched_rules.append("Common / Weak Credential Spray")
        if "T1110 (Brute Force)" not in mitre_ids:
            mitre_ids.append("T1110 (Brute Force)")
        categories.append("Credential Stuffing")
        score += 15

    if endpoint in ("admin_console", "ssh_terminal"):
        score += 15
    elif endpoint == "api_gateway":
        score += 10

    if prior_ip_attempts >= 2:
        matched_rules.append(f"Repeat Source Activity ({prior_ip_attempts + 1} attempts)")
        if "T1110 (Brute Force)" not in mitre_ids:
            mitre_ids.append("T1110 (Brute Force)")
        categories.append("Brute Force")
        score += min(25, prior_ip_attempts * 8)

    score = max(0, min(100, score))
    threat = score_to_threat(score)

    primary_category = categories[0] if categories else (
        "Privileged Access Probe" if endpoint in ("admin_console", "ssh_terminal") else "Suspicious Login Probe"
    )

    # Deduplicate preserving order
    mitre_unique = list(dict.fromkeys(mitre_ids))
    rules_unique = list(dict.fromkeys(matched_rules))

    return {
        "risk_score": score,
        "threat": threat,
        "attack_type": primary_category,
        "matched_rules": rules_unique,
        "mitre_ids": mitre_unique,
    }
