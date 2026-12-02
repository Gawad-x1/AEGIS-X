FROM python:3.12-slim

# Isolated disposable worker image for SSRF-safe URL inspection (AX-607).
# Never executes downloaded binaries (.apk, .exe, scripts) and runs as non-root.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN useradd --create-home --uid 10002 sandboxworker

WORKDIR /worker
COPY pyproject.toml ./
COPY ai_engine ./ai_engine

RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir pydantic PyYAML httpx

USER sandboxworker
ENTRYPOINT ["python", "-m", "ai_engine.url.inspector"]
