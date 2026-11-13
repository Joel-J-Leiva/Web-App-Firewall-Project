# ==============================================================================
# Multi-Architecture Python Dockerfile for Active Deception Honeypot
# Supports: linux/arm64 (Raspberry Pi) and linux/amd64 (x86_64)
# ==============================================================================
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

# Zero external packages required - pure standard library
COPY honeypot.py .

EXPOSE 9090

CMD ["python3", "honeypot.py"]

