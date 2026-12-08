"""Optional webhook alerting for Critical and High severity honeypot events."""

from typing import Tuple
import requests

from src.config import ALERT_WEBHOOK_URL


def send_webhook_alert(event: dict, webhook_url: str | None = None) -> Tuple[bool, str]:
    """Send a concise alert payload to a Discord or Slack compatible webhook.

    Returns (success, status_message).
    """
    target = (webhook_url or ALERT_WEBHOOK_URL or "").strip()
    if not target:
        return False, "No webhook URL configured."

    threat = event.get("threat", "Unknown")
    ip = event.get("ip", "unknown")
    endpoint = event.get("endpoint", "unknown")
    attack_type = event.get("attack_type", "Suspicious Activity")
    risk_score = event.get("risk_score", 0)
    mitre = ", ".join(event.get("mitre_ids", [])) or "N/A"
    username = event.get("username", "(empty)")

    summary_text = (
        f"🚨 **SentinelTrap AI Alert [{threat}]**\n"
        f"- **Attack Type:** {attack_type}\n"
        f"- **Risk Score:** {risk_score}/100\n"
        f"- **Endpoint:** `{endpoint}`\n"
        f"- **Source IP:** `{ip}`\n"
        f"- **Identifier/User:** `{username}`\n"
        f"- **MITRE ATT&CK:** {mitre}"
    )

    # Discord expects {"content": ...}; Slack accepts {"text": ...}
    payload = {"content": summary_text, "text": summary_text}

    try:
        resp = requests.post(target, json=payload, timeout=5)
        if 200 <= resp.status_code < 300:
            return True, f"Alert delivered (HTTP {resp.status_code})."
        return False, f"Webhook returned HTTP {resp.status_code}."
    except requests.RequestException as exc:
        return False, f"Webhook error: {exc}"
