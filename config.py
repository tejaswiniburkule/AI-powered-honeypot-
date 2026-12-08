"""Centralized configuration and constants for SentinelTrap AI."""

import os
from dotenv import load_dotenv

load_dotenv()

APP_TITLE = "SentinelTrap AI — Cyber Deception & Threat SOC"
APP_ICON = "🛡️"

LOG_FILE = os.getenv("HONEYPOT_LOG", "data/honeypot.jsonl")
BLOCKLIST_FILE = os.getenv("BLOCKLIST_FILE", "data/blocklist.json")
GROQ_MODEL = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
LOG_PASSWORDS = os.getenv("LOG_PASSWORDS", "false").lower() == "true"
MAX_FIELD_LEN = 200
COOLDOWN_SECONDS = int(os.getenv("COOLDOWN_SECONDS", "2"))
AUTO_BLOCK_THRESHOLD = int(os.getenv("AUTO_BLOCK_THRESHOLD", "3"))
ALERT_WEBHOOK_URL = os.getenv("ALERT_WEBHOOK_URL", "").strip()

THREAT_LEVELS = ["Critical", "High", "Medium", "Low", "Unknown"]

THREAT_STYLE = {
    "Critical": {"color": "#ef4444", "bg": "rgba(239, 68, 68, 0.16)", "icon": "🚨"},
    "High": {"color": "#f97316", "bg": "rgba(249, 115, 22, 0.16)", "icon": "🔴"},
    "Medium": {"color": "#eab308", "bg": "rgba(234, 179, 8, 0.16)", "icon": "🟠"},
    "Low": {"color": "#22c55e", "bg": "rgba(34, 197, 94, 0.16)", "icon": "🟢"},
    "Unknown": {"color": "#94a3b8", "bg": "rgba(148, 163, 184, 0.16)", "icon": "⚪"},
}

ENDPOINTS = {
    "user_sso": {
        "label": "Corporate SSO",
        "path": "/auth/sso/login",
        "decoy_error": "Authentication failed: invalid corporate username or password.",
    },
    "admin_console": {
        "label": "Admin Root Console",
        "path": "/admin/console",
        "decoy_error": "Access Denied (401): Privileged session token missing or expired.",
    },
    "api_gateway": {
        "label": "API Token Gateway",
        "path": "/api/v1/tokens/verify",
        "decoy_error": '{"error": "invalid_api_key", "status": 401, "message": "Token signature mismatch."}',
    },
    "ssh_terminal": {
        "label": "Web SSH / DB Console",
        "path": "/ops/terminal",
        "decoy_error": "bash: permission denied (publickey,keyboard-interactive). Incident logged.",
    },
}

USER_AGENT_PRESETS = {
    "Auto-detect browser": None,
    "Chrome (Windows)": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/125.0.0.0",
    "sqlmap/1.8.4 (Automated SQLi Scanner)": "sqlmap/1.8.4#stable (https://sqlmap.org)",
    "Hydra/9.5 (Brute Force Tool)": "Mozilla/5.0 Hydra/9.5",
    "curl/8.7.1 (CLI Script)": "curl/8.7.1",
    "python-requests/2.32.3 (Bot)": "python-requests/2.32.3",
}
