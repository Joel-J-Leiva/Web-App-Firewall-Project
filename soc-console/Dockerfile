# ==============================================================================
# Multi-Architecture Python Dockerfile for Local SOC & UBA Console
# Supports: linux/arm64 (Raspberry Pi) and linux/amd64 (x86_64)
# ==============================================================================
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    tcpdump \
    util-linux \
    nftables \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY database.py .
COPY mitre_mapper.py .
COPY uba_engine.py .
COPY pcap_recorder.py .
COPY app.py .
COPY static/ ./static/

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
