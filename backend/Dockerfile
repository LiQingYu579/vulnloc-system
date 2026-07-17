FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
COPY requirements-semgrep.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && python -m venv /opt/semgrep-venv \
    && /opt/semgrep-venv/bin/pip install --no-cache-dir -r requirements-semgrep.txt \
    && groupadd --system vulnloc \
    && useradd --system --gid vulnloc --home-dir /app vulnloc

COPY app ./app
COPY semgrep_rules ./semgrep_rules
COPY demo_assets ./demo_assets
COPY alembic.ini ./alembic.ini
COPY alembic ./alembic
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
    && mkdir -p /app/storage \
    && chown -R vulnloc:vulnloc /app

USER vulnloc

EXPOSE 8000

ENTRYPOINT ["docker-entrypoint.sh"]
