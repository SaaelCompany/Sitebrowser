#!/bin/bash
# Установщик сайта-браузера: отдельный Chrome на каждую учётку.
# По умолчанию домен ainiout.ru. Другой домен: sudo bash install.sh example.com
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

if [ "$(id -u)" -ne 0 ]; then
  echo "Запусти от root: curl -fsSL <адрес install.sh> | sudo bash" >&2
  exit 1
fi

DOMAIN="${1:-ainiout.ru}"
RAW="${SITEBROWSER_RAW:-https://raw.githubusercontent.com/SaaelCompany/Sitebrowser/cursor/browser-installer-bbe9}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd || true)"

fetch() {
  local name="$1" dest="$2"
  if [ -n "${HERE}" ] && [ -f "${HERE}/${name}" ]; then
    cp "${HERE}/${name}" "${dest}"
  else
    curl -fsSL "${RAW}/${name}" -o "${dest}"
  fi
}

echo "Ставлю браузер для https://${DOMAIN}"

apt-get update
apt-get install -y nginx certbot dnsutils python3 python3-aiohttp openssl curl ca-certificates
if ! command -v docker >/dev/null 2>&1; then
  apt-get install -y docker.io
  systemctl enable --now docker
fi

ufw allow 80/tcp || true
ufw allow 443/tcp || true

systemctl stop kasm.service 2>/dev/null || true
systemctl stop kasm-network-plugin.service 2>/dev/null || true
systemctl disable kasm.service 2>/dev/null || true
systemctl disable kasm-network-plugin.service 2>/dev/null || true
rm -f /etc/systemd/system/kasm.service /etc/systemd/system/kasm-network-plugin.service
systemctl daemon-reload || true
if [ -f /opt/kasm/current/docker/docker-compose.yaml ]; then
  export KASM_UID="$(id -u kasm 2>/dev/null || echo 1000)"
  export KASM_GID="$(id -g kasm 2>/dev/null || echo 1000)"
  docker compose -f /opt/kasm/current/docker/docker-compose.yaml down -v --remove-orphans || true
fi
docker ps -aq --filter label=kasm.kasmid | xargs -r docker rm -f || true
docker ps -aq --filter label=browser.session=1 | xargs -r docker rm -f || true
docker rm -f browser 2>/dev/null || true
docker ps -a --format '{{.Names}}' | grep -E '^kasm' | xargs -r docker rm -f || true
docker network rm kasm_default_network 2>/dev/null || true
docker volume rm kasm_db_1.19.0 2>/dev/null || true
rm -rf /opt/kasm
deluser --remove-home kasm 2>/dev/null || true
deluser --remove-home kasm_db 2>/dev/null || true
docker images --format '{{.Repository}}:{{.Tag}}' | grep '^kasmweb/' | grep -v 'kasmweb/chrome:1.19.0' | xargs -r docker rmi || true

systemctl stop nginx 2>/dev/null || true
systemctl stop apache2 2>/dev/null || true
if ss -lnt | awk '{print $4}' | grep -qE ':80$'; then
  echo "Порт 80 всё ещё занят:" >&2
  ss -lntp | grep ':80' || true
  exit 1
fi

if [ ! -f "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]; then
  MYIP="$(curl -4 -fsS --max-time 15 https://ifconfig.me)"
  DNSIP="$(dig +short A "$DOMAIN" | head -1)"
  if [ "$DNSIP" != "$MYIP" ]; then
    echo "${DOMAIN} указывает на '${DNSIP:-пусто}', сервер: ${MYIP}." >&2
    echo "Поставь A-запись @ -> ${MYIP} и запусти установщик снова." >&2
    exit 1
  fi
  certbot certonly --standalone --non-interactive --agree-tos \
    --email "admin@${DOMAIN}" --preferred-challenges http -d "$DOMAIN"
fi

install -d -m 700 /var/lib/browser /var/lib/browser/homes /root
printf '%s\n' "$DOMAIN" > /var/lib/browser/domain
chmod 644 /var/lib/browser/domain
rm -f /var/lib/browser/sessions.json /var/lib/browser/password
fetch broker.py /var/lib/browser/broker.py
fetch browser-user /usr/local/bin/browser-user
chmod 755 /usr/local/bin/browser-user /var/lib/browser/broker.py
python3 -m py_compile /var/lib/browser/broker.py

if [ ! -s /var/lib/browser/users ]; then
  browser-user add owner
else
  browser-user list >/dev/null
fi

cat > /etc/systemd/system/browser-broker.service <<EOF
[Unit]
Description=Per-account Chrome sessions
After=docker.service network-online.target
Requires=docker.service
[Service]
ExecStart=/usr/bin/python3 /var/lib/browser/broker.py
Restart=on-failure
RestartSec=2
Environment=PYTHONUNBUFFERED=1
[Install]
WantedBy=multi-user.target
EOF

echo "Скачиваю Chrome, это несколько минут..."
docker pull kasmweb/chrome:1.19.0
systemctl daemon-reload
systemctl enable --now browser-broker
systemctl restart browser-broker

cat > /etc/nginx/conf.d/upgrade.conf <<'EOF'
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}
EOF
rm -f /etc/nginx/sites-enabled/default
cat > /etc/nginx/sites-available/browser <<EOF
server {
    listen 80;
    server_name ${DOMAIN};
    return 301 https://${DOMAIN}\$request_uri;
}
server {
    listen 443 ssl;
    server_name ${DOMAIN};
    ssl_certificate /etc/letsencrypt/live/${DOMAIN}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/${DOMAIN}/privkey.pem;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        proxy_buffering off;
        client_max_body_size 50m;
    }
}
EOF
ln -sfn /etc/nginx/sites-available/browser /etc/nginx/sites-enabled/browser
nginx -t
systemctl enable nginx
systemctl restart nginx

echo
echo "======== ГОТОВО ========"
cat /root/browser-password.txt
