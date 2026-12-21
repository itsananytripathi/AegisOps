FROM python:3.12-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Create non-root runtime user
RUN useradd --create-home --shell /bin/bash aegisops

# Copy only AegisOps build metadata and source (upstream references excluded by .dockerignore)
COPY pyproject.toml README.md alembic.ini ./
COPY alembic ./alembic
COPY src ./src

# Install AegisOps with PostgreSQL and Streamlit extras
RUN pip install --upgrade pip \
    && pip install ".[postgres,ui]" \
    && chown -R aegisops:aegisops /app

USER aegisops

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "aegisops.main:app", "--host", "0.0.0.0", "--port", "8000"]
