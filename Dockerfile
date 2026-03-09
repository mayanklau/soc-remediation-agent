FROM python:3.11-slim

LABEL org.opencontainers.image.title="Agentic SOC v3 — Remediation Agent"
LABEL org.opencontainers.image.description="Autonomous remediation with Digital Twin, HITL, and auto rollback"
LABEL org.opencontainers.image.source="https://github.com/mayanklau/soc-remediation-agent"

# Non-root user
RUN groupadd -r socagent && useradd -r -g socagent -u 1000 socagent

WORKDIR /app

# Dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# App
COPY remediation_agent.py .
COPY .env.example .env

# Directories
RUN mkdir -p logs && chown -R socagent:socagent /app

USER socagent

EXPOSE 8007

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8007/api/v1/health/live')" || exit 1

CMD ["python", "remediation_agent.py", "--host", "0.0.0.0", "--port", "8007"]
