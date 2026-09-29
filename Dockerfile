FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && \
    apt-get install -y \
    libpcap-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .

RUN pip install --no-cache-dir -r requirements.txt

COPY src ./src

RUN mkdir -p /app/data

ENV PYTHONPATH=/app/src

CMD ["python", "src/main.py"]