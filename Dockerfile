# Agent RAC Admin API — Python 3.12 slim container
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Copy package metadata and source
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src

# Install agent-rac with FastAPI/Uvicorn API extras
RUN pip install --no-cache-dir ".[api]"

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=3).read()" || exit 1

CMD ["uvicorn", "agent_rac.api.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
