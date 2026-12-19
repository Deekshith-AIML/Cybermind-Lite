# CyberMind Lite backend — FastAPI + LangGraph SOC investigation API.
FROM python:3.10-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install dependencies first for better layer caching.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Application code (data/ ships with the image: sample alerts + MITRE KB).
COPY . .

# SQLite checkpoints are created at runtime under /app/db (mounted as a
# volume in docker-compose) and are never baked into the image.
EXPOSE 8000

# backend/ is the build context, so the app module is `main`.
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
