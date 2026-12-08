"""Custom Cyber-SOC CSS and HTML UI helpers for SentinelTrap AI."""

from html import escape
from typing import List

from src.config import THREAT_STYLE

CUSTOM_CSS = """
<style>
    .soc-hero {
        background: linear-gradient(135deg, rgba(0, 229, 255, 0.10) 0%, rgba(17, 24, 39, 0.92) 60%, rgba(34, 197, 94, 0.08) 100%);
        border: 1px solid rgba(0, 229, 255, 0.25);
        border-radius: 16px;
        padding: 1.25rem 1.5rem;
        margin-bottom: 1.2rem;
    }
    .soc-hero-title {
        font-size: 1.85rem;
        font-weight: 800;
        letter-spacing: -0.02em;
        margin: 0;
        color: #f8fafc;
    }
    .soc-hero-sub {
        color: #94a3b8;
        margin: 0.35rem 0 0.75rem 0;
        font-size: 0.95rem;
    }
    .status-strip {
        display: flex;
        flex-wrap: wrap;
        gap: 0.55rem;
    }
    .status-pill {
        display: inline-flex;
        align-items: center;
        gap: 0.35rem;
        padding: 0.25rem 0.75rem;
        border-radius: 999px;
        font-size: 0.78rem;
        font-weight: 600;
        background: rgba(15, 23, 42, 0.85);
        border: 1px solid rgba(148, 163, 184, 0.25);
        color: #cbd5e1;
    }
    .threat-badge {
        display: inline-flex;
        align-items: center;
        gap: 0.4rem;
        padding: 0.35rem 0.9rem;
        border-radius: 999px;
        font-weight: 700;
        font-size: 0.88rem;
    }
    .mitre-pill {
        display: inline-block;
        padding: 0.2rem 0.6rem;
        margin: 0.15rem 0.25rem 0.15rem 0;
        border-radius: 6px;
        font-size: 0.78rem;
        font-family: monospace;
        background: rgba(0, 229, 255, 0.12);
        border: 1px solid rgba(0, 229, 255, 0.30);
        color: #67e8f9;
    }
    .decoy-terminal {
        background: #020617;
        border: 1px solid #1e293b;
        border-left: 4px solid #00e5ff;
        border-radius: 10px;
        padding: 0.9rem 1.1rem;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 0.86rem;
        color: #e2e8f0;
        margin-top: 0.5rem;
    }
    div[data-testid="stMetric"] {
        background: rgba(17, 24, 39, 0.85);
        border: 1px solid rgba(148, 163, 184, 0.18);
        padding: 14px 16px;
        border-radius: 12px;
    }
</style>
"""


def render_threat_badge(threat: str) -> str:
    style = THREAT_STYLE.get(threat, THREAT_STYLE["Unknown"])
    return (
        f'<span class="threat-badge" style="color:{style["color"]};'
        f'background:{style["bg"]};border:1px solid {style["color"]}55;">'
        f'{style["icon"]} {escape(threat)} Threat</span>'
    )


def render_mitre_pills(mitre_ids: List[str]) -> str:
    if not mitre_ids:
        return '<span class="mitre-pill">No MITRE tags matched</span>'
    return "".join(f'<span class="mitre-pill">{escape(tag)}</span>' for tag in mitre_ids)
