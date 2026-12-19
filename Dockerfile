# syntax=docker/dockerfile:1
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    UPI_HOST=0.0.0.0 \
    PORT=5000 \
    UPI_DB_PATH=/data/upi_bank.db \
    UPI_KDF_PROFILE=standard \
    UPI_ENABLE_PROBER=true \
    UPI_PROBE_INTERVAL_SECONDS=30 \
    UPI_TRUST_PROXY=true \
    UPI_RATE_LIMIT_PER_MINUTE=120 \
    UPI_MAX_ACCOUNTS=500

WORKDIR /app

COPY pyproject.toml README.md LICENSE ./
COPY upi_sim ./upi_sim
COPY bank_server.py upi_machine.py user_client.py simulate_10000_users.py pin_security_demo.py prober.py ./

RUN pip install --upgrade pip && pip install ".[qr]" \
    && useradd --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /data \
    && chown -R appuser:appuser /app /data

USER appuser
VOLUME ["/data"]
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.getenv('UPI_PORT') or os.getenv('PORT') or '5000'; urllib.request.urlopen(f'http://127.0.0.1:{port}/api/health', timeout=3).read()"

CMD ["python", "bank_server.py"]
