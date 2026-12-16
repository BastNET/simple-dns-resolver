# Debian 13, pinned by codename: neither a rebuild nor an in-container update
# moves to another Debian release.  See docs/base-os.md.
FROM debian:trixie-slim

# The base image can lag behind the security archive, so upgrade it first:
# otherwise a new image would ship known holes until its first scheduled update.
# systemd-standalone-sysusers satisfies unbound's sysusers dependency without
# pulling in all of systemd.
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get dist-upgrade -y --no-install-recommends \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      systemd-standalone-sysusers unbound dns-root-data ca-certificates python3 tini tzdata \
      certbot python3-cryptography \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /etc/sdns/conf.d /var/lib/sdns /var/lib/sdns-pkg /run/sdns \
 && date +%F > /var/lib/sdns-pkg/baseline

COPY app/ /usr/local/lib/sdns/

ENV PYTHONPATH=/usr/local/lib/sdns \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# 80, 443, 853 and 8443 are used only with TLS_DOMAIN set; 8443 serves only
# /healthz (no credentials needed) unless PANEL_USER is set too.
EXPOSE 53/udp 53/tcp 80/tcp 443/tcp 853/tcp 8443/tcp
VOLUME /var/lib/sdns

HEALTHCHECK --interval=30s --timeout=6s --start-period=60s --retries=3 \
  CMD ["python3", "-m", "sdns.health"]

ENTRYPOINT ["/usr/bin/tini", "--", "python3", "-m", "sdns"]
