# Ransomware Detection & Response System (RDRS)
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    RDRS_ENV=server

WORKDIR /app

# Install system dependencies if required for compiling psutil/reportlab
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    libffi-dev \
    && rm -rf /var/lib/apt/lists/*

# Install python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application source
COPY config.yaml .
COPY app/ ./app/
COPY tests/ ./tests/

# Create runtime directories
RUN mkdir -p data/sandbox data/quarantine data/reports logs

EXPOSE 8000

CMD ["python", "-m", "app.main", "--api", "--host", "0.0.0.0", "--port", "8000"]
