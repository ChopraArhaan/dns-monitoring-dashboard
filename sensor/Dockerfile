# syntax=docker/dockerfile:1

FROM python:3.11-slim AS builder

WORKDIR /build
COPY pyproject.toml .
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.11-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends libpcap0.8 libcap2-bin \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system sensorgroup && useradd --system --gid sensorgroup --create-home sensoruser \
    && setcap cap_net_raw+ep "$(readlink -f "$(which python3)")"

WORKDIR /app
COPY --from=builder /install /usr/local
COPY --chown=sensoruser:sensorgroup dns_sensor ./dns_sensor
COPY --chown=sensoruser:sensorgroup dns_sniffer.py .
COPY --chown=sensoruser:sensorgroup tests/fixtures ./fixtures

USER sensoruser

CMD ["python", "-m", "dns_sensor.cli"]
