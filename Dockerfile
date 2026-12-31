# ecloud-cmsszte-alive slim multi-arch Docker image (python:3.12-alpine)
# Shares base layer with cmcc-cloud-alive on small-flash routers (OpenWrt/ImmortalWrt) & fnOS.
FROM python:3.12-alpine AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /src
COPY requirements.txt ./

# musllinux wheels are used when available; gcc/musl-dev live only in builder stage
RUN apk add --no-cache gcc musl-dev \
    && pip install --prefix=/install -r requirements.txt \
    && rm -rf /install/lib/python*/site-packages/Crypto/SelfTest \
    && find /install -type d -name "__pycache__" -exec rm -rf {} + \
    && find /install -type d -name "tests" -exec rm -rf {} +

FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai \
    CLOUD_PC_CONFIG_FILE=/app/data/cloud_pc.json

RUN apk add --no-cache tzdata \
    && mkdir -p /app/data /opt/apps/com.cmss.saas.ecloudcomputer/files/drivers/CMSS/config \
    && chown -R 1000:1000 /app/data \
    && chmod 0775 /app/data

COPY --from=builder /install /usr/local
WORKDIR /app
COPY *.py ./
COPY l3 ./l3
COPY web ./web
COPY assets ./assets
# Bake default product csap_id stub into image so pure-image deployments (fnOS/OpenWrt)
# work out of the box without cloning source; host bind-mount can still override it.
COPY docker/stubs/installinfo.ini /opt/apps/com.cmss.saas.ecloudcomputer/files/drivers/CMSS/config/installinfo.ini

EXPOSE 8081
USER 1000:1000

ENTRYPOINT ["python", "main.py"]
CMD ["web", "--host", "0.0.0.0", "--port", "8081"]
