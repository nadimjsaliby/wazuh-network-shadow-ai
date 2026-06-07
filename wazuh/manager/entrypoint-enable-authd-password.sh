#!/bin/bash
# Toggle authd password authentication on. The official wazuh-manager
# image ships with `<use_password>no</use_password>` and the lab agent
# always sends a password (its install configures
# WAZUH_REGISTRATION_PASSWORD), so without this patch every enrollment
# is rejected with `Invalid request for new agent`.
set -e
sed -i 's|<use_password>no</use_password>|<use_password>yes</use_password>|' /var/ossec/etc/ossec.conf
echo "[lab] enabled <use_password>yes</use_password> for authd"
