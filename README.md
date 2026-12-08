# 🛡️ SentinelTrap AI — Cyber Deception Honeypot & Threat SOC

An upgraded, modular **AI-Powered Honeypot & Threat Intelligence SOC Dashboard** built with **Streamlit**, **Plotly**, **Groq AI**, and a deterministic **MITRE ATT&CK Heuristic Engine**.

Repository: [tejaswiniburkule/AI-powered-honeypot-](https://github.com/tejaswiniburkule/AI-powered-honeypot-)

---

## ✨ What's New & Modified

Compared to a basic dual-form login honeypot, **SentinelTrap AI** introduces a complete **Cyber-SOC Dark UI** and multi-layer deception & triage features:

### 🎨 Modified UI
- **Cyber-SOC Dark Theme** (`.streamlit/config.toml` + `src/ui_styles.py`) with obsidian surfaces, severity badges (`Critical`, `High`, `Medium`, `Low`), MITRE ATT&CK pills, and terminal-style decoy responses.
- **4-Tab SOC Workflow**:
  1. **🕵️ Decoy Traps**: 4 interactive deception portals (**Corporate SSO**, **Admin Root Console**, **API Token Gateway**, **Web SSH / DB Console**) with a toggleable **SOC Analyst X-Ray** telemetry overlay.
  2. **📊 Threat Intelligence SOC**: Interactive **Plotly** charts (Severity Donut, Attack Vector Ranking, 15-min Attack Timeline, Targeted Surfaces) + 5 live KPI cards.
  3. **🚨 Forensics & Quarantine**: Searchable event table, raw JSON forensic inspector, and live **IP Quarantine Manager** (manual + automatic blocking).
  4. **📑 Reports & Alerts**: One-click **Markdown Incident Report** & **CSV** exports, plus **Discord / Slack Webhook** alerting.
- **Demo & Attacker Simulator** in the sidebar: Simulate source IPs, attack scanner User-Agents (`sqlmap`, `Hydra`, `curl`), or seed 12 realistic attack events with one click.

### ⚙️ Upgraded Features
- **Offline-Resilient Threat Engine (`src/detector.py`)**: Detects SQL Injection, Command Injection, XSS, Path Traversal, Automated Scanners, API Token Harvesting, and Default/Privileged Credentials with `0–100` risk scoring and **MITRE ATT&CK** technique mapping (`T1190`, `T1059`, `T1078`, `T1110`, `T1595`, `T1552`, `T1083`).
- **Groq AI Enrichment + Fallback (`src/ai_analyzer.py`)**: Uses Groq (`llama-3.3-70b-versatile`) when `GROQ_API_KEY` is configured and gracefully falls back to the local heuristic engine when offline or unconfigured.
- **Automated IP Quarantine (`src/storage.py`)**: Automatically blocks IPs on `Critical` payloads or repeated `High` threat attempts.
- **Webhook Alerting (`src/alerts.py`)**: Optional real-time Discord/Slack notifications for High & Critical detections.

---

## 📁 Project Structure

```text
AI-powered-honeypot-/
├── .streamlit/
│   └── config.toml         # Custom Cyber-SOC dark theme
├── src/
│   ├── __init__.py
│   ├── ai_analyzer.py      # Groq AI triage + offline heuristic fallback
│   ├── alerts.py           # Discord / Slack webhook notifications
│   ├── config.py           # Centralized settings, endpoints, styles
│   ├── detector.py         # Regex rule engine, MITRE ATT&CK tags, risk scoring
│   ├── storage.py          # JSONL telemetry, IP blocklist, demo generator, reports
│   └── ui_styles.py        # Custom SOC CSS & HTML badges
├── tests/
│   └── test_detector.py    # Unit tests for detection & storage
├── ai_honeypot.py          # Main Streamlit entrypoint
├── requirements.txt
├── .env.example
└── .gitignore
```

---

## 🚀 Quick Start

1. **Clone the repository:**
   ```bash
   git clone https://github.com/tejaswiniburkule/AI-powered-honeypot-.git
   cd AI-powered-honeypot-
   ```

2. **Create a virtual environment & install dependencies:**
   ```bash
   python -m venv .venv
   # Windows:
   .venv\Scripts\activate
   # macOS / Linux:
   source .venv/bin/activate

   pip install -r requirements.txt
   ```

3. **Configure environment (optional for Groq AI & Webhooks):**
   ```bash
   cp .env.example .env
   # Edit .env and add GROQ_API_KEY if you want LLM enrichment
   ```
   > **Note:** The app runs cleanly even without a `GROQ_API_KEY` using its built-in Heuristic & MITRE ATT&CK engine.

4. **Launch the application:**
   ```bash
   streamlit run ai_honeypot.py
   ```

5. **Run unit tests:**
   ```bash
   python -m unittest discover -s tests
   ```

---

## ⚠️ Disclaimer
This tool is intended strictly for **authorized cybersecurity research, education, and defensive deception monitoring**. Do not deploy on unauthorized networks or log real user credentials in plaintext.
