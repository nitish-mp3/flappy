FROM ghcr.io/home-assistant/base:latest

ARG BUILD_VERSION
ARG BUILD_ARCH
LABEL \
    io.hass.version="${BUILD_VERSION}" \
    io.hass.type="app" \
    io.hass.arch="${BUILD_ARCH}"

# knxd and pyusb are optional: USB support degrades without them.
RUN apk add --no-cache python3 py3-pip py3-cryptography socat jq curl ca-certificates udev libusb \
    && (apk add --no-cache py3-pyusb 2>/dev/null || pip3 install --no-cache-dir --break-system-packages pyusb \
        || echo "WARN: pyusb not available - native USB will be disabled") \
    && (apk add --no-cache knxd 2>/dev/null || echo "WARN: knxd not in repo - USB uses the native bridge")

COPY requirements.txt /app/
RUN pip3 install --no-cache-dir --break-system-packages -r /app/requirements.txt

COPY rootfs /
COPY flappy /app/flappy
COPY www /app/www
COPY healthcheck.sh /healthcheck.sh
ENV PYTHONPATH=/app
RUN chmod 0755 /healthcheck.sh /etc/cont-init.d/knx-failover.sh \
        /etc/services.d/knx-failover/run /etc/services.d/knx-failover/finish

HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 CMD /healthcheck.sh
