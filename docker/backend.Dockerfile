FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    AEGIS_X_ENV=production

RUN useradd --create-home --uid 10001 aegis && \
    mkdir -p /data && chown -R aegis:aegis /data

WORKDIR /app
COPY pyproject.toml README.md ./
COPY ai_engine ./ai_engine
COPY backend ./backend
COPY contracts ./contracts

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir ".[backend,ai]"

USER aegis
EXPOSE 8000

# Supply --ssl-keyfile and --ssl-certfile or terminate TLS at an upstream reverse proxy.
CMD ["uvicorn", "backend.app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
