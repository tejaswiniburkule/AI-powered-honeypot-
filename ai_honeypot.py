"""SentinelTrap AI — Cyber Deception Honeypot & Threat Intelligence SOC."""

import hashlib
from html import escape
import json
import os
import time

import pandas as pd
import plotly.express as px
import streamlit as st

from src.ai_analyzer import analyze_interaction, get_groq_api_key
from src.alerts import send_webhook_alert
from src.config import (
    ALERT_WEBHOOK_URL,
    APP_ICON,
    APP_TITLE,
    AUTO_BLOCK_THRESHOLD,
    COOLDOWN_SECONDS,
    ENDPOINTS,
    GROQ_MODEL,
    LOG_FILE,
    LOG_PASSWORDS,
    MAX_FIELD_LEN,
    THREAT_LEVELS,
    THREAT_STYLE,
    USER_AGENT_PRESETS,
)
from src.storage import (
    block_ip,
    build_markdown_report,
    clear_all_data,
    count_ip_attempts,
    evaluate_auto_block,
    generate_demo_events,
    is_ip_blocked,
    load_attempts,
    load_blocklist,
    unblock_ip,
    write_event,
)
from src.ui_styles import CUSTOM_CSS, render_mitre_pills, render_threat_badge

st.set_page_config(page_title=APP_TITLE, page_icon=APP_ICON, layout="wide")
st.markdown(CUSTOM_CSS, unsafe_allow_html=True)


def clean_input(value: str) -> str:
    cleaned = "".join(ch for ch in (value or "") if ch.isprintable())
    return cleaned[:MAX_FIELD_LEN]


def get_request_metadata(override_ip: str, override_ua_label: str) -> tuple[str, str]:
    """Resolve client IP and User-Agent from headers or sidebar simulation overrides."""
    header_ip, header_ua = "127.0.0.1", "Mozilla/5.0"
    try:
        headers = st.context.headers
        fwd = headers.get("X-Forwarded-For", "").split(",")[0].strip()
        if fwd:
            header_ip = fwd
        if headers.get("User-Agent"):
            header_ua = headers.get("User-Agent")
    except Exception:
        pass

    final_ip = override_ip.strip() if override_ip.strip() else header_ip
    preset_ua = USER_AGENT_PRESETS.get(override_ua_label)
    final_ua = preset_ua if preset_ua else header_ua
    return clean_input(final_ip), clean_input(final_ua)


def process_decoy_submission(
    endpoint_key: str,
    identifier: str,
    secret_payload: str,
    override_ip: str,
    override_ua_label: str,
    show_xray: bool,
    webhook_url: str,
    auto_alert_enabled: bool,
) -> None:
    """Handle an incoming decoy portal submission, run threat analysis, and log telemetry."""
    ip, user_agent = get_request_metadata(override_ip, override_ua_label)

    if is_ip_blocked(ip):
        st.error(f"⛔ **403 Forbidden — Access Quarantined**: Source IP `{ip}` is currently on the SOC blocklist.")
        return

    now = time.time()
    if now - st.session_state.get("last_attempt_ts", 0) < COOLDOWN_SECONDS:
        st.warning("Rate limit triggered. Please wait a moment before retrying.")
        return
    st.session_state["last_attempt_ts"] = now

    identifier_clean = clean_input(identifier)
    secret_clean = clean_input(secret_payload)
    prior_attempts = count_ip_attempts(ip)

    with st.spinner("Processing authentication & telemetry..."):
        result = analyze_interaction(
            ip=ip,
            username=identifier_clean,
            secret_input=secret_clean,
            user_agent=user_agent,
            endpoint=endpoint_key,
            prior_ip_attempts=prior_attempts,
        )

    event = {
        "type": "login_attempt",
        "endpoint": endpoint_key,
        "ip": ip,
        "username": identifier_clean,
        "user_agent": user_agent,
        "password_sha256": hashlib.sha256(secret_clean.encode()).hexdigest(),
        "password_length": len(secret_clean),
        "threat": result["threat"],
        "risk_score": result["risk_score"],
        "attack_type": result["attack_type"],
        "matched_rules": result["matched_rules"],
        "mitre_ids": result["mitre_ids"],
        "engine": result["engine"],
        "analysis": result["analysis"],
    }
    if LOG_PASSWORDS:
        event["password"] = secret_clean

    saved_event = write_event(event)
    newly_blocked = evaluate_auto_block(ip, result["threat"])

    if auto_alert_enabled and result["threat"] in ("Critical", "High") and webhook_url:
        send_webhook_alert(saved_event, webhook_url=webhook_url)

    # 1. Convincing decoy response shown to the attacker
    decoy_msg = ENDPOINTS[endpoint_key]["decoy_error"]
    st.markdown(
        f'<div class="decoy-terminal"><strong>Response [{ENDPOINTS[endpoint_key]["path"]}]:</strong>'
        f"<br>{escape(decoy_msg)}</div>",
        unsafe_allow_html=True,
    )
    if newly_blocked:
        st.warning(f"🛡️ SOC Quarantine activated for `{ip}` (threshold or Critical payload reached).")

    # 2. Optional live SOC Analyst X-Ray view
    if show_xray:
        st.markdown("---")
        st.markdown("#### 🔍 SOC Analyst X-Ray (Live Capture)")
        st.markdown(render_threat_badge(result["threat"]), unsafe_allow_html=True)

        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Risk Score", f"{result['risk_score']} / 100")
        c2.metric("Attack Vector", result["attack_type"])
        c3.metric("Source IP", ip)
        c4.metric("Engine", "Groq AI" if "Groq" in result["engine"] else "Heuristic")

        st.progress(result["risk_score"] / 100.0)
        st.markdown("**MITRE ATT&CK Mapping:** " + render_mitre_pills(result["mitre_ids"]), unsafe_allow_html=True)
        st.info(result["analysis"])

        with st.expander("Inspect Captured Telemetry Payload"):
            st.json(saved_event)


def render_sidebar(df_all: pd.DataFrame, blocklist: dict) -> dict:
    """Render SOC Control Center sidebar and return active simulation/UI settings."""
    with st.sidebar:
        st.header("🛡️ SOC Control Center")
        has_groq = bool(get_groq_api_key())
        st.caption(f"AI Engine: {'🟢 Groq (' + GROQ_MODEL + ')' if has_groq else '🟡 Offline Heuristic Mode'}")
        st.caption(f"Password Storage: {'⚠️ Plaintext ON' if LOG_PASSWORDS else '🔒 SHA-256 Hash Only'}")
        st.caption(f"Auto-Quarantine Threshold: `{AUTO_BLOCK_THRESHOLD}` High events")

        st.divider()
        st.subheader("🧪 Demo & Attacker Simulation")
        show_xray = st.toggle("Show SOC Analyst X-Ray on traps", value=True)
        override_ip = st.text_input(
            "Simulated Source IP (blank = auto)",
            value="",
            placeholder="e.g. 185.220.101.42",
        )
        override_ua = st.selectbox("Simulated User-Agent", list(USER_AGENT_PRESETS.keys()))

        if st.button("⚡ Simulate 12 Attack Events", use_container_width=True):
            added = generate_demo_events(12)
            st.success(f"Generated {added} simulated threat events.")
            st.rerun()

        st.divider()
        st.subheader("📈 Live Counters")
        c1, c2 = st.columns(2)
        c1.metric("Events", len(df_all))
        c2.metric("Blocked IPs", len(blocklist))

        if os.path.exists(LOG_FILE):
            with open(LOG_FILE, "rb") as f:
                st.download_button(
                    "⬇️ Download Raw JSONL",
                    f,
                    file_name="honeypot_telemetry.jsonl",
                    use_container_width=True,
                )

        confirm_clear = st.checkbox("Confirm reset logs & blocklist")
        if st.button("🗑️ Reset All Telemetry", disabled=not confirm_clear, use_container_width=True):
            clear_all_data()
            st.rerun()

    return {
        "show_xray": show_xray,
        "override_ip": override_ip,
        "override_ua": override_ua,
    }


def render_decoy_traps(settings: dict, webhook_url: str, auto_alert: bool) -> None:
    """Render the 4 interactive decoy surfaces."""
    st.subheader("🎯 Active Cyber Deception Portals")
    st.caption("Interact with any decoy surface below to test threat detection, MITRE tagging, and AI triage.")

    col_left, col_right = st.columns(2)

    with col_left:
        with st.container(border=True):
            st.markdown("#### 👤 Corporate SSO Portal (`/auth/sso/login`)")
            with st.form("form_sso"):
                u_sso = st.text_input("Corporate Email / Username", placeholder="e.g. alice.chen or ' OR 1=1 --")
                p_sso = st.text_input("Password", type="password", placeholder="Enter password")
                if st.form_submit_button("Sign In", type="primary", use_container_width=True):
                    process_decoy_submission(
                        "user_sso", u_sso, p_sso,
                        settings["override_ip"], settings["override_ua"],
                        settings["show_xray"], webhook_url, auto_alert,
                    )

        with st.container(border=True):
            st.markdown("#### 🔑 API Token Gateway (`/api/v1/tokens/verify`)")
            with st.form("form_api"):
                u_api = st.text_input("Client / Service ID", placeholder="e.g. svc_billing")
                p_api = st.text_input("Bearer / Secret Key", type="password", placeholder="e.g. sk-live-...")
                if st.form_submit_button("Verify Token", type="primary", use_container_width=True):
                    process_decoy_submission(
                        "api_gateway", u_api, p_api,
                        settings["override_ip"], settings["override_ua"],
                        settings["show_xray"], webhook_url, auto_alert,
                    )

    with col_right:
        with st.container(border=True):
            st.markdown("#### 🔒 Admin Root Console (`/admin/console`)")
            with st.form("form_admin"):
                u_adm = st.text_input("Privileged Username", placeholder="admin / root")
                p_adm = st.text_input("Root Passphrase", type="password", placeholder="Enter passphrase")
                if st.form_submit_button("Authenticate Root", type="primary", use_container_width=True):
                    process_decoy_submission(
                        "admin_console", u_adm, p_adm,
                        settings["override_ip"], settings["override_ua"],
                        settings["show_xray"], webhook_url, auto_alert,
                    )

        with st.container(border=True):
            st.markdown("#### 💻 Web SSH / DB Console (`/ops/terminal`)")
            with st.form("form_ssh"):
                u_ssh = st.text_input("SSH User / DB Role", placeholder="root / postgres")
                p_ssh = st.text_input("Command / Auth Payload", placeholder="e.g. ; cat /etc/passwd && whoami")
                if st.form_submit_button("Execute / Connect", type="primary", use_container_width=True):
                    process_decoy_submission(
                        "ssh_terminal", u_ssh, p_ssh,
                        settings["override_ip"], settings["override_ua"],
                        settings["show_xray"], webhook_url, auto_alert,
                    )


def render_soc_dashboard(df_all: pd.DataFrame, blocklist: dict) -> None:
    """Render interactive Plotly Threat Intelligence SOC charts and KPIs."""
    if df_all.empty:
        st.info("No telemetry captured yet. Trigger a decoy portal or click **Simulate 12 Attack Events** in the sidebar.")
        return

    f1, f2 = st.columns(2)
    ep_options = sorted(df_all["endpoint"].unique())
    th_options = [t for t in THREAT_LEVELS if t in set(df_all["threat"].unique())]
    sel_endpoints = f1.multiselect("Filter Endpoints", ep_options, default=ep_options)
    sel_threats = f2.multiselect("Filter Severity", th_options, default=th_options)

    df = df_all[df_all["endpoint"].isin(sel_endpoints) & df_all["threat"].isin(sel_threats)]
    if df.empty:
        st.warning("No events match the selected filters.")
        return

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Captured Events", len(df))
    m2.metric("Critical / High", int(df["threat"].isin(["Critical", "High"]).sum()))
    m3.metric("Avg Risk Score", f"{df['risk_score'].mean():.1f}/100")
    m4.metric("Unique Source IPs", df["ip"].nunique())
    m5.metric("Quarantined IPs", len(blocklist))

    c1, c2 = st.columns(2)
    with c1:
        sev_counts = df["threat"].value_counts().reset_index()
        sev_counts.columns = ["Threat", "Count"]
        color_map = {k: v["color"] for k, v in THREAT_STYLE.items()}
        fig_donut = px.pie(
            sev_counts,
            names="Threat",
            values="Count",
            hole=0.55,
            title="Threat Severity Distribution",
            color="Threat",
            color_discrete_map=color_map,
        )
        fig_donut.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#e2e8f0",
            margin=dict(l=10, r=10, t=40, b=10),
        )
        st.plotly_chart(fig_donut, use_container_width=True)

    with c2:
        vec_counts = df["attack_type"].value_counts().head(8).reset_index()
        vec_counts.columns = ["Attack Vector", "Count"]
        fig_vec = px.bar(
            vec_counts,
            x="Count",
            y="Attack Vector",
            orientation="h",
            title="Top Attack Vectors",
            color="Count",
            color_continuous_scale="Tealgrn",
        )
        fig_vec.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#e2e8f0",
            yaxis=dict(autorange="reversed"),
            margin=dict(l=10, r=10, t=40, b=10),
            coloraxis_showscale=False,
        )
        st.plotly_chart(fig_vec, use_container_width=True)

    c3, c4 = st.columns(2)
    with c3:
        timeline = (
            df.set_index("timestamp")
            .groupby([pd.Grouper(freq="15min"), "threat"])
            .size()
            .reset_index(name="Events")
        )
        fig_time = px.area(
            timeline,
            x="timestamp",
            y="Events",
            color="threat",
            title="Attack Timeline (15-min buckets)",
            color_discrete_map={k: v["color"] for k, v in THREAT_STYLE.items()},
        )
        fig_time.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#e2e8f0",
            margin=dict(l=10, r=10, t=40, b=10),
        )
        st.plotly_chart(fig_time, use_container_width=True)

    with c4:
        ep_counts = df["endpoint"].value_counts().reset_index()
        ep_counts.columns = ["Endpoint", "Hits"]
        fig_ep = px.bar(
            ep_counts,
            x="Endpoint",
            y="Hits",
            title="Targeted Decoy Surfaces",
            color="Hits",
            color_continuous_scale="Burg",
        )
        fig_ep.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(0,0,0,0)",
            font_color="#e2e8f0",
            margin=dict(l=10, r=10, t=40, b=10),
            coloraxis_showscale=False,
        )
        st.plotly_chart(fig_ep, use_container_width=True)


def render_forensics_feed(df_all: pd.DataFrame, blocklist: dict) -> None:
    """Render searchable forensic event table, detail inspector, and IP quarantine manager."""
    if df_all.empty:
        st.info("No forensic events logged yet.")
        return

    search_q = st.text_input("🔎 Search IP, username, attack type, or MITRE ID", placeholder="e.g. 185.220 or SQL or T1190")
    df_view = df_all.sort_values("timestamp", ascending=False).copy()
    if search_q.strip():
        q = search_q.strip().lower()
        mask = (
            df_view["ip"].astype(str).str.lower().str.contains(q, regex=False)
            | df_view["username"].astype(str).str.lower().str.contains(q, regex=False)
            | df_view["attack_type"].astype(str).str.lower().str.contains(q, regex=False)
            | df_view["mitre_ids"].astype(str).str.lower().str.contains(q, regex=False)
        )
        df_view = df_view[mask]

    display_cols = ["timestamp", "threat", "risk_score", "endpoint", "ip", "username", "attack_type", "engine"]
    st.dataframe(df_view[display_cols].head(150), use_container_width=True, hide_index=True)

    st.divider()
    col_inspect, col_block = st.columns([2, 1])

    with col_inspect:
        st.markdown("#### 🔬 Forensic Event Inspector")
        if not df_view.empty:
            options = [
                f"#{idx} | {row['threat']} ({row['risk_score']}/100) | {row['ip']} -> {row['endpoint']}"
                for idx, row in df_view.head(50).iterrows()
            ]
            selected_label = st.selectbox("Select event to inspect", options)
            sel_idx = int(selected_label.split("|")[0].strip().lstrip("#"))
            row = df_view.loc[sel_idx]

            st.markdown(render_threat_badge(row["threat"]), unsafe_allow_html=True)
            st.markdown("**MITRE ATT&CK:** " + render_mitre_pills(row["mitre_ids"]), unsafe_allow_html=True)
            st.info(row["analysis"])
            with st.expander("Raw JSON Record"):
                record_dict = row.to_dict()
                record_dict["timestamp"] = str(record_dict["timestamp"])
                st.json(record_dict)

    with col_block:
        st.markdown("#### 🚫 IP Quarantine Manager")
        manual_ip = st.text_input("Block IP manually", placeholder="e.g. 185.220.101.42")
        manual_reason = st.text_input("Reason", value="Manual SOC containment")
        if st.button("Quarantine IP", use_container_width=True) and manual_ip.strip():
            block_ip(manual_ip.strip(), manual_reason)
            st.success(f"Quarantined `{manual_ip.strip()}`")
            st.rerun()

        if blocklist:
            st.markdown("**Currently Quarantined:**")
            for blocked_ip, meta in list(blocklist.items()):
                b1, b2 = st.columns([3, 1])
                b1.caption(f"`{blocked_ip}` — {meta.get('reason', '')}")
                if b2.button("Unblock", key=f"unblock_{blocked_ip}"):
                    unblock_ip(blocked_ip)
                    st.rerun()
        else:
            st.caption("No IPs currently quarantined.")


def render_reports_and_alerts(df_all: pd.DataFrame, blocklist: dict) -> tuple[str, bool]:
    """Render export options (Markdown/CSV/JSON) and webhook alert configuration."""
    st.subheader("📑 Incident Reports & Real-Time Alerting")

    col_rep, col_alert = st.columns(2)
    with col_rep:
        st.markdown("#### Export Incident Telemetry")
        md_report = build_markdown_report(df_all, blocklist)
        st.download_button(
            "⬇️ Download Markdown SOC Report",
            data=md_report,
            file_name="sentineltrap_incident_report.md",
            mime="text/markdown",
            use_container_width=True,
        )
        if not df_all.empty:
            st.download_button(
                "⬇️ Download Filtered Telemetry (CSV)",
                data=df_all.to_csv(index=False),
                file_name="sentineltrap_telemetry.csv",
                mime="text/csv",
                use_container_width=True,
            )
        with st.expander("Preview Markdown Report"):
            st.markdown(md_report)

    with col_alert:
        st.markdown("#### 🔔 Discord / Slack Webhook Alerts")
        webhook_url = st.text_input(
            "Webhook URL",
            value=ALERT_WEBHOOK_URL,
            type="password",
            placeholder="https://discord.com/api/webhooks/...",
        )
        auto_alert = st.checkbox("Auto-send webhook on Critical / High detections", value=bool(ALERT_WEBHOOK_URL))
        if st.button("Send Test Webhook Alert", use_container_width=True):
            sample = {
                "threat": "High",
                "attack_type": "Webhook Connectivity Test",
                "risk_score": 75,
                "endpoint": "admin_console",
                "ip": "203.0.113.99",
                "username": "soc_test",
                "mitre_ids": ["T1078 (Valid Accounts)"],
            }
            ok, msg = send_webhook_alert(sample, webhook_url=webhook_url)
            if ok:
                st.success(msg)
            else:
                st.error(msg)

    return webhook_url, auto_alert


def main() -> None:
    df_all = load_attempts()
    blocklist = load_blocklist()
    settings = render_sidebar(df_all, blocklist)

    has_groq = bool(get_groq_api_key())
    engine_label = f"Groq AI ({GROQ_MODEL}) + Heuristics" if has_groq else "Offline Heuristic Engine"

    st.markdown(
        f"""
        <div class="soc-hero">
            <h1 class="soc-hero-title">{APP_ICON} SentinelTrap AI</h1>
            <p class="soc-hero-sub">
                Multi-surface cyber deception honeypot with MITRE ATT&CK fingerprinting, automated quarantine, and AI threat triage.
            </p>
            <div class="status-strip">
                <span class="status-pill">⚙️ Engine: {escape(engine_label)}</span>
                <span class="status-pill">🎯 Active Traps: {len(ENDPOINTS)}</span>
                <span class="status-pill">📊 Captured Events: {len(df_all)}</span>
                <span class="status-pill">🚫 Quarantined IPs: {len(blocklist)}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_traps, tab_soc, tab_feed, tab_reports = st.tabs(
        [
            "🕵️ Decoy Traps",
            "📊 Threat Intelligence SOC",
            "🚨 Forensics & Quarantine",
            "📑 Reports & Alerts",
        ]
    )

    with tab_reports:
        webhook_url, auto_alert = render_reports_and_alerts(df_all, blocklist)

    with tab_traps:
        render_decoy_traps(settings, webhook_url, auto_alert)

    with tab_soc:
        render_soc_dashboard(df_all, blocklist)

    with tab_feed:
        render_forensics_feed(df_all, blocklist)


if __name__ == "__main__":
    main()
