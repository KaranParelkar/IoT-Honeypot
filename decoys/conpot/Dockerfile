# =============================================================================
# Conpot 1.0.0 (pinned git tag, not :latest)
#
# Why build: hub.docker.com/r/honeynet/conpot is roughly 8 years old, while
# 1.0.0 (Sep 2026) is a platform rewrite - asyncio runtime, TOML templates,
# new log sinks and new protocol libraries. The official Dockerfile also pins
# python:3.14, so we follow it.
#
# Single stage on purpose: conpot needs no compiler at runtime, but trimming
# build deps across two stages would duplicate a 1 GB python install for a
# decoy that is rebuilt rarely. Build deps are purged in the same layer.
# =============================================================================
FROM python:3.14-slim

ARG CONPOT_VERSION=1.0.0

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      git build-essential libffi-dev libssl-dev \
 && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch "v${CONPOT_VERSION}" \
      https://github.com/mushorg/conpot.git /src \
 && cd /src \
 && pip install --no-cache-dir uv \
 && uv pip install --system --no-cache . \
 && pip uninstall -y -q uv \
 && cd / \
 && rm -rf /src

# Same uid the compose file runs as, so the mounted log dir ownership is stable.
RUN useradd --create-home --uid 1000 --user-group conpot \
 && mkdir -p /data/logs/conpot \
 && chown -R 1000:1000 /data

# Conpot copies its packaged fake FTP filesystem into tests/data/_temp_fs at
# startup. The compose file mounts a volume there (rootfs stays read-only), and
# a named volume inherits ownership from the image, so hand it to conpot's uid.
RUN chown -R 1000:1000 /usr/local/lib/python3.14/site-packages/conpot/tests/data

# The shipped default template listens on high ports (5020/10201/16100/8800)
# because it is meant for unprivileged dev runs. On its own container ip the
# decoy should answer Modbus on 502, S7comm on 102, SNMP on 161 and HTTP on 80.
RUN set -eux; \
    T=/usr/local/lib/python3.14/site-packages/conpot/templates/default; \
    sed -i 's/^port = 5020$/port = 502/' "$T/modbus.toml"; \
    sed -i 's/^port = 10201$/port = 102/' "$T/s7comm.toml"; \
    sed -i 's/^port = 16100$/port = 161/' "$T/snmp.toml"; \
    sed -i 's/^port = 8800$/port = 80/' "$T/http.toml"; \
    grep -H '^port' "$T"/*.toml

COPY conpot.cfg /opt/conpot/conpot.cfg

USER conpot
WORKDIR /home/conpot

# Native ports: 502 modbus, 102 s7comm, 161/udp snmp, 80 http, plus ftp/tftp/
# bacnet/enip/ipmi from the template.
EXPOSE 502 102 161/udp 80

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD ["python3", "-c", "import socket; socket.create_connection(('127.0.0.1', 502), 3).close()"]

ENTRYPOINT ["python", "-m", "conpot"]
CMD ["--template", "default", \
     "--config", "/opt/conpot/conpot.cfg", \
     "--logfile", "/data/logs/conpot/conpot.log", \
     "--temp_dir", "/tmp"]
