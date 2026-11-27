#!/usr/bin/env bash
# Полное удаление vpnhub: службы, конфиги, ключи, правила firewall.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "Запустите от root"; exit 1; }
read -r -p "Удалить vpnhub, ВСЕ ключи и пользователей? [y/N] " ans
[[ $ans =~ ^[Yy]$ ]] || exit 0

for u in vpnhub-panel vpnhub-firewall openvpn-server@server wg-quick@wg0 xl2tpd pptpd strongswan-starter; do
  systemctl disable --now "$u" 2>/dev/null
done
for u in $(systemctl list-units --all --plain --no-legend "openvpn-server@vr*" "wg-quick@wgr*" | awk '{print $1}'); do
  systemctl disable --now "$u" 2>/dev/null
done
ip rule show | awk -F: '$1>10000 && $1<10255 {print $1}' | while read -r p; do ip rule del priority "$p"; done
for spec in "filter INPUT VPNHUB-IN" "filter FORWARD VPNHUB-FWD" "nat POSTROUTING VPNHUB-NAT" "mangle FORWARD VPNHUB-MSS" "mangle PREROUTING VPNHUB-MARK" "nat PREROUTING VPNHUB-DNAT" "filter FORWARD VPNHUB-PEER" "filter FORWARD VPNHUB-ISO"; do
  set -- $spec
  iptables -t "$1" -D "$2" -j "$3" 2>/dev/null
  iptables -t "$1" -F "$3" 2>/dev/null
  iptables -t "$1" -X "$3" 2>/dev/null
done
for f in /etc/ipsec.conf /etc/ipsec.secrets /etc/xl2tpd/xl2tpd.conf /etc/pptpd.conf /etc/ppp/chap-secrets; do
  [[ -f $f.vpnhub-orig ]] && mv "$f.vpnhub-orig" "$f"
done
rm -rf /etc/vpnhub /opt/vpnhub /etc/openvpn/server /etc/openvpn/easy-rsa /etc/wireguard/wg0.conf /etc/wireguard/wgr*.conf /var/log/openvpn-vr*.log \
  /etc/ppp/options.xl2tpd /etc/ppp/options.pptpd /etc/ppp/ip-up.d/vpnhub \
  /etc/systemd/system/vpnhub-*.service /etc/nginx/conf.d/vpnhub.conf /usr/local/bin/vpnhub \
  /etc/sysctl.d/99-vpnhub.conf
systemctl daemon-reload
systemctl reload nginx 2>/dev/null
echo "vpnhub удалён. Пакеты (openvpn, wireguard-tools, strongswan, xl2tpd, pptpd, nginx) оставлены."
