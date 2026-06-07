# Endpoint container for the network-side Shadow-AI detection lab.
# Ubuntu 22.04 + Wazuh agent + dnsmasq + Python (browser-driver) +
# the egress watcher sidecar. All package versions pinned. Run inside
# docker compose, not on a host.

FROM ubuntu:22.04

ARG WAZUH_AGENT_VERSION=4.10.0-1
ARG WAZUH_MANAGER=wazuh-manager
ARG WAZUH_REGISTRATION_PASSWORD=labpassword

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    WAZUH_MANAGER=${WAZUH_MANAGER} \
    WAZUH_REGISTRATION_PASSWORD=${WAZUH_REGISTRATION_PASSWORD}

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        ca-certificates curl gnupg lsb-release sudo \
        python3 python3-pip python3-venv \
        iproute2 iputils-ping dnsutils tcpdump procps \
        net-tools jq git less vim-tiny tini xxd file \
        dnsmasq \
 && rm -rf /var/lib/apt/lists/*

# wazuh agent
RUN curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH \
        | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
 && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
        > /etc/apt/sources.list.d/wazuh.list \
 && apt-get update \
 && WAZUH_MANAGER="${WAZUH_MANAGER}" \
    WAZUH_REGISTRATION_PASSWORD="${WAZUH_REGISTRATION_PASSWORD}" \
    apt-get install -y --no-install-recommends "wazuh-agent=${WAZUH_AGENT_VERSION}" \
 && apt-mark hold wazuh-agent \
 && rm -rf /var/lib/apt/lists/*

# lab user with the on-disk locations a real desktop endpoint has for
# Chrome/Firefox extensions and native messaging hosts
RUN useradd --create-home --shell /bin/bash labuser \
 && mkdir -p \
        /home/labuser/.config/google-chrome/Default/Extensions \
        /home/labuser/.config/google-chrome/NativeMessagingHosts \
        /home/labuser/.mozilla/firefox/lab.default/extensions \
        /home/labuser/.mozilla/native-messaging-hosts \
 && chown -R labuser:labuser /home/labuser

# lab payload
COPY browser-driver  /opt/lab/browser-driver
COPY egress-watcher  /opt/lab/egress-watcher
COPY triggers        /opt/lab/triggers
RUN chmod -R +x /opt/lab/triggers /opt/lab/browser-driver/bin /opt/lab/egress-watcher/bin 2>/dev/null || true \
 && chown -R labuser:labuser /opt/lab

# wazuh agent ossec.conf — FIM + log monitoring tuned for the network sources
COPY docker/ossec.conf /var/ossec/etc/ossec.conf
RUN chown root:wazuh /var/ossec/etc/ossec.conf && chmod 0640 /var/ossec/etc/ossec.conf

# dnsmasq config — log queries to a file the Wazuh agent ingests
COPY docker/dnsmasq.conf /etc/dnsmasq.conf
RUN chmod 0644 /etc/dnsmasq.conf

COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# build provenance
RUN { echo "wazuh-agent: ${WAZUH_AGENT_VERSION}"; \
      echo "dnsmasq: $(dnsmasq --version | head -1 2>/dev/null || echo unknown)"; \
      echo "python3: $(python3 --version 2>&1)"; } > /opt/lab/BUILD_INFO

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["sleep", "infinity"]
