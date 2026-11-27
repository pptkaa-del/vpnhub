#!/usr/bin/env bash
#
# vpnhub — OpenVPN + WireGuard + L2TP/IPsec + PPTP на одном VDS с веб-панелью.
#
# Установка:      sudo ./install.sh [параметры]
# Обновление:     git pull && sudo ./install.sh     (конфиги и пользователи сохраняются)
#
# Параметры (только при первой установке):
#   --endpoint HOST       внешний IP или домен (по умолчанию — автоопределение)
#   --panel-port N        порт веб-панели (8443)
#   --ovpn-port N         порт OpenVPN (1194)      --ovpn-proto udp|tcp
#   --wg-port N           порт WireGuard (51820)
#   --no-openvpn --no-wireguard --no-l2tp --no-pptp   отключить протокол
#   --openvpn-net / --wireguard-net / --l2tp-net / --pptp-net CIDR   VPN-подсети
#
# Поддерживаемые ОС: Ubuntu 22.04 / 24.04, Debian 11 / 12. Виртуализация KVM
# (на OpenVZ/LXC обычно нет модулей WireGuard/PPP).
set -euo pipefail

SRC=$(cd "$(dirname "$0")" && pwd)
APP=/opt/vpnhub
PANEL_PORT=8443
declare -A ENABLE=([openvpn]=1 [wireguard]=1 [l2tp]=1 [pptp]=1)

info() { echo -e "\e[32m[+]\e[0m $*"; }
warn() { echo -e "\e[33m[!]\e[0m $*" >&2; }
die()  { echo -e "\e[31m[x]\e[0m $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Запустите от root: sudo ./install.sh"
[[ -f /etc/debian_version ]] || die "Поддерживаются только Ubuntu/Debian"

ARGS=("$@")
while [[ $# -gt 0 ]]; do
  case $1 in
    --panel-port) PANEL_PORT=$2; shift 2;;
    --no-openvpn|--no-wireguard|--no-l2tp|--no-pptp) ENABLE[${1#--no-}]=0; shift;;
    --endpoint|--ovpn-port|--ovpn-proto|--wg-port|--*-net) shift 2;;
    -h|--help) sed -n '2,19p' "$0" | sed 's/^# \{0,1\}//'; exit 0;;
    *) die "Неизвестный параметр: $1";;
  esac
done

FIRST_INSTALL=1; [[ -f /etc/vpnhub/state.json ]] && FIRST_INSTALL=0

virt=$(systemd-detect-virt 2>/dev/null || true)
if [[ $virt == openvz || $virt == lxc ]]; then
  warn "Виртуализация $virt: WireGuard, L2TP и PPTP могут не работать (нет модулей ядра). Рекомендуется KVM."
fi

# ---------------------------------------------------------------- packages ---
export DEBIAN_FRONTEND=noninteractive
info "Установка пакетов…"
apt-get update -qq
apt-get install -y -qq curl ca-certificates openssl iptables iproute2 nginx qrencode \
  python3 python3-flask python3-waitress >/dev/null

try_install() {  # proto packages...
  local proto=$1; shift
  [[ ${ENABLE[$proto]} == 1 ]] || return 0
  if ! apt-get install -y -qq "$@" >/dev/null 2>&1; then
    warn "Не удалось установить пакеты для $proto ($*) — протокол будет отключён"
    ENABLE[$proto]=0
    ARGS+=("--no-$proto")
  fi
}
try_install openvpn   openvpn easy-rsa
try_install wireguard wireguard-tools
try_install l2tp      strongswan strongswan-starter xl2tpd ppp
try_install pptp      pptpd ppp

if [[ ${ENABLE[openvpn]} == 1 ]]; then
  ver=$(openvpn --version | awk 'NR==1{print $2}')
  if [[ $(printf '%s\n2.5\n' "$ver" | sort -V | head -1) != 2.5 ]]; then
    warn "OpenVPN $ver старше 2.5 — OpenVPN отключён. Используйте Ubuntu 22.04+ / Debian 11+."
    ARGS+=(--no-openvpn)
  fi
fi
if [[ ${ENABLE[pptp]} == 1 ]]; then
  modprobe ppp_mppe 2>/dev/null || warn "Модуль ppp_mppe не загружен — PPTP-шифрование может не работать"
fi

# -------------------------------------------------------------------- code ---
info "Копирование vpnhub в $APP…"
mkdir -p "$APP"
rm -rf "$APP/vpnhub"
cp -r "$SRC/vpnhub" "$APP/vpnhub"
find "$APP" -name '__pycache__' -prune -exec rm -rf {} +
cat > /usr/local/bin/vpnhub <<EOF
#!/bin/sh
PYTHONPATH=$APP exec python3 -m vpnhub.cli "\$@"
EOF
chmod 755 /usr/local/bin/vpnhub

# -------------------------------------------------------------------- init ---
if [[ $FIRST_INSTALL == 1 ]]; then
  if ss -lnt -H | awk '{print $4}' | grep -q ":$PANEL_PORT\$"; then
    die "Порт панели $PANEL_PORT занят. Укажите другой: --panel-port 9443"
  fi
  info "Настройка VPN-сервисов…"
  INIT_OUT=$(vpnhub init "${ARGS[@]}" --panel-port "$PANEL_PORT") || die "Инициализация не удалась"
else
  info "Обновление: пользователи и ключи сохранены, применяю конфигурацию…"
  vpnhub apply >/dev/null
  PANEL_PORT=$(python3 -c 'import json;print(json.load(open("/etc/vpnhub/state.json"))["settings"]["panel_port"])')
fi

# ---------------------------------------------------------------- systemd ---
cat > /etc/systemd/system/vpnhub-panel.service <<EOF
[Unit]
Description=vpnhub web panel
After=network.target

[Service]
Environment=PYTHONPATH=$APP
ExecStart=/usr/bin/python3 -c "from waitress import serve; from vpnhub.web import app; serve(app, host='127.0.0.1', port=8001, threads=4)"
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF

cat > /etc/systemd/system/vpnhub-firewall.service <<EOF
[Unit]
Description=vpnhub firewall rules
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/bin/vpnhub apply

[Install]
WantedBy=multi-user.target
EOF

# ------------------------------------------------------------------ nginx ---
TLS=/etc/vpnhub/tls
if [[ ! -f $TLS/cert.pem ]]; then
  mkdir -p "$TLS"
  CN=$(python3 -c 'import json;print(json.load(open("/etc/vpnhub/state.json"))["settings"]["endpoint"])')
  SAN="DNS:$CN"; [[ $CN =~ ^[0-9.]+$ ]] && SAN="IP:$CN"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$CN" \
    -addext "subjectAltName=$SAN" -keyout "$TLS/key.pem" -out "$TLS/cert.pem" 2>/dev/null
  chmod 600 "$TLS/key.pem"
fi
cat > /etc/nginx/conf.d/vpnhub.conf <<EOF
# vpnhub web panel
server {
    listen $PANEL_PORT ssl;
    server_name _;
    ssl_certificate     $TLS/cert.pem;
    ssl_certificate_key $TLS/key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    client_max_body_size 1m;
    location / {
        proxy_pass http://127.0.0.1:8001;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-Proto https;
    }
}
EOF
nginx -t -q || die "Ошибка конфигурации nginx: nginx -t"

systemctl daemon-reload
systemctl enable -q vpnhub-firewall vpnhub-panel nginx
systemctl restart vpnhub-panel nginx

if [[ $FIRST_INSTALL == 1 ]]; then
  echo "$INIT_OUT"
  echo
  echo "Браузер предупредит о самоподписанном сертификате — это нормально, продолжите."
  echo "Пользователи из командной строки: vpnhub add|del|list|show — см. vpnhub --help"
else
  info "Обновлено. Панель: https://<сервер>:$PANEL_PORT"
fi
