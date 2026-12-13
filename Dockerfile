FROM python:3.13-alpine

RUN apk add --no-cache \
    bash \
    bind-tools \
    netcat-openbsd \
    curl \
    openssl

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN chmod +x sni-scanner.sh scanner.py

# Preserve the legacy default entry point. Override the command to use
# `python3 scanner.py ...` inside the container.
CMD ["bash", "sni-scanner.sh"]
