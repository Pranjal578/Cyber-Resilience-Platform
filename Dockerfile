FROM python:3.11-slim AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc g++ && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --upgrade pip && pip install --no-cache-dir -r requirements.txt

# ─── Runtime Stage ────────────────────────────────────────────────────────────

FROM python:3.11-slim AS runtime

WORKDIR /app

# Non-root user for security
RUN useradd -m -u 1000 appuser

COPY --from=builder /usr/local/lib/python3.11 /usr/local/lib/python3.11
COPY --from=builder /usr/local/bin /usr/local/bin

COPY api/       ./api/
COPY src/       ./src/

# data/ may not exist yet (no trained model) — create an empty placeholder
RUN mkdir -p ./data/models
COPY data/      ./data/

RUN chown -R appuser:appuser /app
USER appuser

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=10s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:5000/api/health')" || exit 1

CMD ["gunicorn", "api.app:create_app()", "--workers=4", "--bind=0.0.0.0:5000", "--timeout=120", "--log-level=info"]
