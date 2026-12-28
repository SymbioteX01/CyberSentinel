# CyberSentinel Edge v2.0 — Backend API & Worker Image (CPU-Only, Non-Root)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --gid 10001 csuser \
    && useradd --uid 10001 --gid 10001 --no-create-home --shell /usr/sbin/nologin csuser

WORKDIR /app

COPY packages/cybersentinel_core /app/packages/cybersentinel_core
COPY backend/requirements.txt /app/backend/requirements.txt

RUN pip install --upgrade pip \
    && pip install -e /app/packages/cybersentinel_core \
    && pip install -r /app/backend/requirements.txt

COPY backend /app/backend

RUN mkdir -p /app/backend/data/quarantine /app/backend/data/parquet \
    && chown -R 10001:10001 /app/backend/data

WORKDIR /app/backend
USER 10001:10001

EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health/live', timeout=3).read()"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
