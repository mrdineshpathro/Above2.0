FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# System deps (libpcap for scapy capture support)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpcap0.8 \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md LICENSE NOTICE ./
COPY above ./above
COPY rules ./rules
COPY config ./config

RUN pip install -U pip && pip install ".[all]"

# Non-root runtime user
RUN useradd -m -u 1000 above && mkdir -p /data && chown -R above:above /data /app
USER above

ENV ABOVE_DATA_DIR=/data

EXPOSE 8080

ENTRYPOINT ["above"]
CMD ["--help"]
