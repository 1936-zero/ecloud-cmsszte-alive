FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai \
    CLOUD_PC_CONFIG_FILE=/app/data/cloud_pc.json

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
# Bake default product csap_id stub into image so pure-image deployments (e.g. fnOS/NAS)
# work out of the box without cloning source; host bind-mount can still override it.
RUN mkdir -p /app/data /opt/apps/com.cmss.saas.ecloudcomputer/files/drivers/CMSS/config \
    && cp /app/docker/stubs/installinfo.ini /opt/apps/com.cmss.saas.ecloudcomputer/files/drivers/CMSS/config/installinfo.ini \
    && chown -R 1000:1000 /app/data \
    && chmod 0775 /app/data

EXPOSE 8081

USER 1000:1000

ENTRYPOINT ["python", "main.py"]
CMD ["web", "--host", "0.0.0.0", "--port", "8081"]
