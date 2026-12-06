FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 APP_ENV=production RUKN_DATA_DIR=/data
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py index.html account.html account.js maintenance.py test_preview_features.py ./
RUN pip install --no-cache-dir pytest httpx && python -m pytest -q test_preview_features.py && pip uninstall -y pytest httpx
RUN apt-get update && apt-get install -y --no-install-recommends gosu && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /data/private_uploads && useradd --create-home --uid 10001 appuser && chown -R appuser:appuser /app /data
USER root
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s CMD python -c "import os,urllib.request; urllib.request.urlopen('http://127.0.0.1:'+os.getenv('PORT','8000')+'/healthz',timeout=3)"
CMD ["sh", "-c", "set -eu; mkdir -p /data/private_uploads; chown -R appuser:appuser /data; chmod 700 /data /data/private_uploads; umask 077; exec gosu appuser uvicorn app:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips=${FORWARDED_ALLOW_IPS:-127.0.0.1}"]
