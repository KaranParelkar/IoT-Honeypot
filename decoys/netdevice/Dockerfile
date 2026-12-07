# =============================================================================
# Camera / managed-switch / branch-router decoy.
#
# Alpine + Python stdlib only: no pip install, no shell needed at runtime and
# nothing in the image can execute a captured payload. Runs as uid 1000 and
# binds the device's native ports (80/23/554), so it needs exactly one
# capability, NET_BIND_SERVICE, on top of cap_drop ALL, read_only and
# no-new-privileges from docker-compose.yml.
# =============================================================================
FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEVICE_PROFILE=camera \
    DEVICE_HTTP_PORT=80 \
    DEVICE_TELNET_PORT=23 \
    DEVICE_RTSP_PORT=554 \
    DEVICE_LOG=/data/logs/netdevice/camera.jsonl

RUN adduser -D -u 1000 netdevice \
    && mkdir -p /data/logs/netdevice \
    && chown -R 1000:1000 /data/logs/netdevice /app 2>/dev/null || true

WORKDIR /app
COPY --chown=1000:1000 netdevice.py /app/netdevice.py

USER 1000:1000
EXPOSE 80 23 554

HEALTHCHECK --interval=30s --timeout=4s --start-period=10s --retries=3 \
    CMD python -c "import os,socket,sys; s=socket.create_connection(('127.0.0.1',int(os.environ.get('DEVICE_HTTP_PORT','80'))),3); s.close(); sys.exit(0)"

CMD ["python", "-u", "/app/netdevice.py"]
