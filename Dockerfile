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

FROM python:3.12-alpine AS runtime

RUN apk add --no-cache tzdata \
    && cp /usr/share/zoneinfo/Asia/Shanghai /etc/localtime \
    && echo "Asia/Shanghai" > /etc/timezone \
    && mkdir -p /tmp/tzkeep/Asia \
    && cp /usr/share/zoneinfo/Asia/Shanghai /tmp/tzkeep/Asia/Shanghai \
    && cp /usr/share/zoneinfo/UTC /tmp/tzkeep/UTC \
    && rm -rf /usr/share/zoneinfo/* \
    && mv /tmp/tzkeep/* /usr/share/zoneinfo/ \
    && rm -rf /tmp/tzkeep \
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

# Strip unused stdlib/pip bloat and flatten into /out for a 1-layer vfs-friendly image
RUN rm -rf /usr/local/lib/python3.12/ensurepip \
           /usr/local/lib/python3.12/idlelib \
           /usr/local/lib/python3.12/tkinter \
           /usr/local/lib/python3.12/turtledemo \
           /usr/local/lib/python3.12/pydoc_data \
           /usr/local/lib/python3.12/site-packages/pip* \
           /usr/local/lib/python3.12/site-packages/setuptools* \
           /usr/local/lib/python3.12/site-packages/wheel* \
           /usr/local/bin/pip* \
           /usr/include /usr/local/include /usr/share/man /usr/share/doc /var/cache/apk/* \
    && find /usr/local/lib/python3.12 -type d -name "__pycache__" -exec rm -rf {} + \
    && mkdir -p /out/proc /out/sys /out/dev /out/tmp /out/run \
    && chmod 1777 /out/tmp \
    && for d in app bin data etc home lib lib64 opt root sbin usr var; do [ -e "/$d" ] && cp -a "/$d" /out/; done

FROM scratch
WORKDIR /app
COPY --from=runtime /out /

ENV PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    LANG=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai \
    CLOUD_PC_CONFIG_FILE=/app/data/cloud_pc.json

EXPOSE 8081
USER 1000:1000

ENTRYPOINT ["python", "main.py"]
CMD ["web", "--host", "0.0.0.0", "--port", "8081"]
