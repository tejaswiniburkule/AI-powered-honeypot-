# All-in-One Production Dockerfile for AI-Powered Honeypot
FROM python:3.12-slim

# Prevent Python bytecode files, flush logs immediately, and configure defaults
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8501 \
    HONEYPOT_LOG=/app/data/honeypot.jsonl \
    BLOCKLIST_FILE=/app/data/blocklist.json \
    LOG_PASSWORDS=false \
    COOLDOWN_SECONDS=2 \
    AUTO_BLOCK_THRESHOLD=3 \
    GROQ_MODEL=llama-3.3-70b-versatile \
    STREAMLIT_SERVER_HEADLESS=true \
    STREAMLIT_BROWSER_GATHER_USAGE_STATS=false

WORKDIR /app

# Install curl for container health checks
RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# Copy application source and Streamlit theme config
COPY . .

# Ensure persistent data directory exists
RUN mkdir -p /app/data

EXPOSE 8501

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD sh -c "curl -fsS http://localhost:${PORT:-8501}/_stcore/health || exit 1"

# Start the AI-Powered Honeypot Streamlit server (supports dynamic $PORT on Render/Railway/Fly/Cloud Run)
CMD ["sh", "-c", "python -m streamlit run ai_honeypot.py --server.port=${PORT:-8501} --server.address=0.0.0.0 --server.headless=true"]
