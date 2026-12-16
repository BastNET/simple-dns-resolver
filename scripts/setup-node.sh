#!/bin/bash
# Set up a fresh Debian host as a resolver node.  Run as root.  Safe to run again.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
env_file=/root/sdns/.env

# Ask for a number from 1 to $2 into $reply; empty is allowed.
ask_day() {
    while true; do
        read -rp "$1" reply < /dev/tty
        if [ -z "$reply" ] || { [[ $reply =~ ^[0-9]+$ ]] && [ "$reply" -ge 1 ] && [ "$reply" -le "$2" ]; }; then
            return
        fi
        echo "Enter a number from 1 to $2, or nothing."
    done
}

# Ask first, so the rest runs unattended.  An existing .env is kept.
# Password logins go off only with a key to log in by: one root has already, or
# one that is pasted here.
ssh_key="" passwords_off=""
if [ -f /root/.ssh/authorized_keys ] \
        && grep -v '^[[:space:]]*#' /root/.ssh/authorized_keys | grep -qE '(^|[[:space:]])(ssh-|ecdsa-|sk-)'; then
    read -rp "Root already has an SSH key.  Turn off password logins (be sure that key works)? [y/N]: " answer < /dev/tty
    if [[ $answer =~ ^[Yy] ]]; then passwords_off=yes; fi
else
    read -rp "SSH public key for root, to turn password logins off (empty: leave as is): " ssh_key < /dev/tty
    if [ -n "$ssh_key" ]; then
        if ! { [[ $ssh_key =~ ^(ssh-|ecdsa-|sk-) ]] && ssh-keygen -l -f - <<< "$ssh_key" >/dev/null 2>&1; }; then
            echo "That is not an SSH public key.  It is the one line in a .pub file." >&2
            exit 1
        fi
        passwords_off=yes
    fi
fi
if [ ! -f "$env_file" ]; then
    read -rp "Name for DoT and DoH (empty: plain DNS only): " domain < /dev/tty
    read -rp "Who may query [0.0.0.0/0 = everyone]: " allow < /dev/tty
    echo "Blocklist size (this host has $(free -m | awk '/^Mem:/ {print $2}') MiB of memory):"
    echo "  1) full    846,000 domains, needs about 2 GB"
    echo "  2) medium  289,000 domains, fits 1 GB"
    echo "  3) mini    127,000 domains, fits 512 MB"
    read -rp "Choose 1, 2 or 3 [1]: " list < /dev/tty
    ask_day "Day of the month (1-28) for package updates in the container (empty: random): " 28
    update_day=$reply
    read -rsp "Cluster secret, the same on every node (empty: one node): " secret < /dev/tty
    echo
    peers=""
    if [ -n "$secret" ]; then
        read -rp "Addresses of all nodes (empty: those the name resolves to): " peers < /dev/tty
    fi
else
    # Run again: show the days in use and let them be changed.
    current=$(sed -n "s/^AUTO_UPDATE_DAY=['\"]*\([0-9]*\).*/\1/p" "$env_file")
    if [ -z "$current" ]; then
        current=$(docker compose -f /root/sdns/docker-compose.yml exec -T sdns cat /var/lib/sdns/update-day \
            2>/dev/null | tr -dc '0-9' || true)
    fi
    ask_day "Day of the month (1-28) for package updates in the container [now ${current:-a random day, not known yet}; Enter keeps it]: " 28
    update_day=$reply
fi
timer=/etc/systemd/system/monthly-reboot-check.timer
reboot_day=""
if [ -f "$timer" ]; then
    current=$(sed -n 's/^OnCalendar=\*-\*-\([0-9]*\),.*/\1/p' "$timer")
    ask_day "Reboot day of the host (1-14, and 14 days later) [now ${current:-unknown}; Enter keeps it]: " 14
    reboot_day=$reply
fi

apt-get update
apt-get install -y ca-certificates curl wget nano htop lsof jq dnsutils vnstat tuned systemd-timesyncd cron \
    dphys-swapfile ufw unattended-upgrades apt-listchanges needrestart reboot-notifier

timedatectl set-timezone UTC

# Docker, from Docker's repository
for package in docker.io docker-compose docker-doc docker-buildx podman-docker containerd runc; do
    if dpkg -s "$package" >/dev/null 2>&1; then apt-get remove -y "$package"; fi
done
install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc
chmod a+r /etc/apt/keyrings/docker.asc
cat > /etc/apt/sources.list.d/docker.sources <<EOF
Types: deb
URIs: https://download.docker.com/linux/debian
Suites: $(. /etc/os-release && echo "$VERSION_CODENAME")
Components: stable
Architectures: $(dpkg --print-architecture)
Signed-By: /etc/apt/keyrings/docker.asc
EOF
apt-get update
apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# Free port 53
if systemctl is-active --quiet systemd-resolved; then
    mkdir -p /etc/systemd/resolved.conf.d
    printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/sdns.conf
    ln -sf /run/systemd/resolve/resolv.conf /etc/resolv.conf
    systemctl restart systemd-resolved
fi

# Automatic updates
cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
EOF
mkdir -p /etc/needrestart/conf.d
echo "\$nrconf{restart} = 'a';" > /etc/needrestart/conf.d/99-local.conf

# Reboot if an update asks for it, on a day picked for this host and two weeks
# after it, so that the nodes do not go down together
cat > /etc/systemd/system/monthly-reboot-check.service <<'EOF'
[Unit]
Description=Reboot if an update needs it

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'if [ -f /var/run/reboot-required ]; then systemctl reboot; fi'
EOF
if [ ! -f "$timer" ] || [ -n "$reboot_day" ]; then   # kept when run again, unless changed
    day=${reboot_day:-$((RANDOM % 14 + 1))}
    cat > "$timer" <<EOF
[Unit]
Description=Check for a needed reboot twice a month

[Timer]
OnCalendar=*-*-$day,$((day + 14)) 00:00:00
RandomizedDelaySec=6h

[Install]
WantedBy=timers.target
EOF
fi
systemctl daemon-reload
systemctl enable --now monthly-reboot-check.timer systemd-timesyncd cron docker tuned vnstat

# SSH by key only, if asked for
if [ -n "$ssh_key" ]; then
    install -m 0700 -d /root/.ssh
    touch /root/.ssh/authorized_keys
    chmod 600 /root/.ssh/authorized_keys
    # On its own line, also if the file does not end with a newline.
    printf '\n%s\n' "$ssh_key" >> /root/.ssh/authorized_keys
fi
if [ -n "$passwords_off" ]; then
    # sshd takes the first value it reads, so this file sorts before the others.
    printf '%s\n' "PermitRootLogin prohibit-password" "PubkeyAuthentication yes" \
        "PasswordAuthentication no" "KbdInteractiveAuthentication no" \
        > /etc/ssh/sshd_config.d/00-sdns.conf
    sshd -t
    systemctl try-reload-or-restart ssh
fi

# Firewall, IPv4 only
sed -i 's/^IPV6=.*/IPV6=no/' /etc/default/ufw
ufw limit 22/tcp
for port in 53/udp 53/tcp 80/tcp 443/tcp 853/tcp 8443/tcp; do ufw allow "$port"; done
ufw --force enable

# CrowdSec
curl -fsSL https://install.crowdsec.net | sh
# Two steps: the bouncer asks crowdsec for its key as it is installed, so
# crowdsec has to be set up first.
apt-get install -y crowdsec
# Without a key it cannot start, so this may fail; the next lines then make one.
apt-get install -y crowdsec-firewall-bouncer-nftables || true
if ! cscli bouncers list -o raw | grep -q firewall; then
    key=$(cscli bouncers add firewall-bouncer -o raw)
    sed -i "s|^api_key:.*|api_key: $key|" /etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml
fi
dpkg --configure -a

# The resolver
mkdir -p /root/sdns
cat > /root/sdns/docker-compose.yml <<'EOF'
services:
  resolver:
    image: bastnet/sdns-res:latest
    pull_policy: always
    container_name: sdns
    restart: unless-stopped
    network_mode: host
    env_file:
      - path: .env
        required: false
    volumes:
      - sdns-state:/var/lib/sdns
    cap_drop: [ALL]
    cap_add: [NET_BIND_SERVICE, SETUID, SETGID, KILL, CHOWN, DAC_OVERRIDE, FOWNER]
    security_opt:
      - no-new-privileges:true
    ulimits:
      nofile: 65536
    stop_grace_period: 30s
    logging:
      driver: json-file
      options:
        max-size: 10m
        max-file: "3"

volumes:
  sdns-state:
EOF
if [ ! -f "$env_file" ]; then
    hagezi=https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/rpz
    case "${list:-1}" in
        2) blocklist="$hagezi/tif.medium.txt" ;;
        3) blocklist="$hagezi/tif.mini.txt" ;;
        *) blocklist="$hagezi/tif-1.txt,$hagezi/tif-2.txt" ;;
    esac
    (
        umask 077
        cat > "$env_file" <<EOF
ALLOW='${allow:-0.0.0.0/0}'
BLOCKLIST_URLS='$blocklist'
AUTO_UPDATE_DAY='$update_day'
TLS_DOMAIN='$domain'
CLUSTER_SECRET='$secret'
CLUSTER_PEERS='$peers'
EOF
    )
elif [ -n "$update_day" ]; then
    if grep -q '^AUTO_UPDATE_DAY=' "$env_file"; then
        sed -i "s/^AUTO_UPDATE_DAY=.*/AUTO_UPDATE_DAY='$update_day'/" "$env_file"
    else
        printf "AUTO_UPDATE_DAY='%s'\n" "$update_day" >> "$env_file"
    fi
fi
(cd /root/sdns && docker compose up -d)

# Pull and restart on a new image, once a day
echo "$((RANDOM % 60)) 4 * * * root cd /root/sdns && docker compose up -d --quiet-pull && docker image prune -f" \
    > /etc/cron.d/sdns-update

echo
grep OnCalendar "$timer"
echo "Done.  Settings are in /root/sdns/.env.  Watch it start:  cd /root/sdns && docker compose logs -f"
