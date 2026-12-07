# =============================================================================
# MQTT decoy companion: fake sensor fleet + JSON traffic log
#
# Two jobs, both local to decoy-net:
#   1. publish realistic *retained* telemetry so a scanner that subscribes sees
#      a live plant instead of an empty broker;
#   2. subscribe to '#' and write every observed message as JSON, because stock
#      Mosquitto only emits a text broker log.
#
# No network access is needed at build time beyond the pip install.
# =============================================================================
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt \
 && rm -f /tmp/requirements.txt \
 && useradd --create-home --uid 1000 --user-group fleet \
 && mkdir -p /data/logs/mqtt \
 && chown -R 1000:1000 /data

COPY fleet.py /opt/fleet/fleet.py

USER 1000:1000
WORKDIR /opt/fleet

# Healthy = the broker is reachable from this container (the fleet's whole job).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python3", "-c", "import os,socket; socket.create_connection((os.environ.get('MQTT_HOST','decoy-mosquitto'), int(os.environ.get('MQTT_PORT','1883'))), 3).close()"]

CMD ["python3", "/opt/fleet/fleet.py"]
