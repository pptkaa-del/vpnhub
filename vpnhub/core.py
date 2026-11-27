"""vpnhub core: состояние и генерация конфигов OpenVPN, WireGuard, L2TP/IPsec, PPTP.

Источник истины — /etc/vpnhub/state.json. Все конфиги сервисов генерируются
из него функцией apply(); веб-панель и CLI работают только через этот модуль.
"""
import fcntl
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import string
import subprocess
import tarfile
import tempfile
import time
from contextlib import contextmanager

ETC = "/etc/vpnhub"
STATE = ETC + "/state.json"
LOCK = ETC + "/.lock"
PPP_ROUTES = ETC + "/ppp-routes"
EASYRSA = "/etc/openvpn/easy-rsa"
OVPN = "/etc/openvpn/server"
OVPN_STATUS = "/var/log/openvpn-status.log"
OVPN_MGMT = ("127.0.0.1", 7505)
WG_CONF = "/etc/wireguard/wg0.conf"
CHAP = "/etc/ppp/chap-secrets"

PROTOS = {
    "openvpn": "OpenVPN",
    "wireguard": "WireGuard",
    "l2tp": "L2TP/IPsec",
    "pptp": "PPTP",
}
DEFAULT_NETS = {
    "openvpn": "10.8.0.0/24",
    "wireguard": "10.9.0.0/24",
    "l2tp": "10.10.0.0/24",
    "pptp": "10.11.0.0/24",
}
DNS = ["1.1.1.1", "8.8.8.8"]
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
PPP_PASS_RE = re.compile(r"^[A-Za-z0-9!@#%^*_+=.,:-]{8,64}$")


class VpnError(Exception):
    pass


# ----------------------------------------------------------------- helpers ---
def run(cmd, input=None, check=True, cwd=None, env=None):
    r = subprocess.run(cmd, input=input, capture_output=True, text=True, cwd=cwd, env=env)
    if check and r.returncode != 0:
        raise VpnError("%s: %s" % (" ".join(cmd), (r.stderr or r.stdout).strip()))
    return r.stdout


def write(path, content, mode=0o644):
    """Атомарная запись. Возвращает True, если содержимое изменилось."""
    try:
        with open(path) as f:
            if f.read() == content:
                os.chmod(path, mode)
                return False
    except FileNotFoundError:
        pass
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        f.write(content)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    return True


def backup_once(path):
    if os.path.exists(path) and not os.path.exists(path + ".vpnhub-orig"):
        shutil.copy2(path, path + ".vpnhub-orig")


def gen_password(n=16):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


@contextmanager
def locked():
    os.makedirs(ETC, mode=0o700, exist_ok=True)
    with open(LOCK, "w") as f:
        fcntl.flock(f, fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f, fcntl.LOCK_UN)


def load():
    if not os.path.exists(STATE):
        raise VpnError("vpnhub не инициализирован. Запустите install.sh")
    with open(STATE) as f:
        return json.load(f)


def save(st):
    write(STATE, json.dumps(st, indent=2, ensure_ascii=False), 0o600)


def wan_iface():
    out = run(["ip", "-4", "route", "show", "default"])
    m = re.search(r"\bdev (\S+)", out)
    if not m:
        raise VpnError("Не найден интерфейс с маршрутом по умолчанию")
    return m.group(1)


def detect_public_ip():
    for url in ("https://api.ipify.org", "https://ifconfig.me", "https://icanhazip.com"):
        r = subprocess.run(["curl", "-4", "-fsS", "--max-time", "5", url], capture_output=True, text=True)
        ip = r.stdout.strip()
        try:
            ipaddress.IPv4Address(ip)
            return ip
        except ValueError:
            continue
    out = run(["ip", "-4", "route", "get", "1.1.1.1"])
    m = re.search(r"\bsrc (\S+)", out)
    return m.group(1) if m else ""


def net_of(st, proto):
    return ipaddress.ip_network(st["settings"]["nets"][proto])


def server_ip(st, proto):
    return str(next(net_of(st, proto).hosts()))


def enabled(st):
    return st["settings"]["enabled"]


def users(st, proto=None):
    return [u for u in st["users"] if proto is None or u["proto"] == proto]


def get_user(st, name):
    for u in st["users"]:
        if u["name"] == name:
            return u
    raise VpnError("Пользователь '%s' не найден" % name)


def router_lans(st, exclude=None):
    return [u["lan"] for u in st["users"] if u["kind"] == "router" and u["name"] != exclude]


def all_vpn_nets(st):
    return [st["settings"]["nets"][p] for p in enabled(st)]


def mask_pair(cidr):
    n = ipaddress.ip_network(cidr)
    return "%s %s" % (n.network_address, n.netmask)


def used_routes():
    """Подсети, которые уже есть в таблице маршрутов (для проверки конфликтов)."""
    nets = []
    for line in run(["ip", "-4", "route", "show"]).splitlines():
        tok = line.split()[0] if line.split() else ""
        if tok == "default":
            continue
        try:
            nets.append(ipaddress.ip_network(tok, strict=False))
        except ValueError:
            pass
    return nets


def port_busy(port, proto):
    flag = "-lnu" if proto == "udp" else "-lnt"
    out = run(["ss", flag, "-H"], check=False)
    return any(line.split()[3].endswith(":%d" % port) for line in out.splitlines() if len(line.split()) > 3)


# ------------------------------------------------------------- validation ---
def validate_lan(st, lan, name=None):
    try:
        # strict=False: «192.168.60.1/24» (адрес роутера) превращается в «192.168.60.0/24»
        n = ipaddress.ip_network(lan, strict=False)
    except ValueError:
        raise VpnError("Неверная подсеть '%s'. Пример: 192.168.50.0/24" % lan)
    if n.version != 4 or not n.is_private or n.prefixlen < 8:
        raise VpnError("LAN-подсеть должна быть частной IPv4-подсетью (например 192.168.50.0/24)")
    for p in PROTOS:
        if n.overlaps(ipaddress.ip_network(st["settings"]["nets"][p])):
            raise VpnError("Подсеть %s пересекается с VPN-подсетью %s" % (lan, PROTOS[p]))
    for u in st["users"]:
        if u["kind"] == "router" and u["name"] != name and n.overlaps(ipaddress.ip_network(u["lan"])):
            raise VpnError("Подсеть %s пересекается с LAN роутера '%s' (%s)" % (lan, u["name"], u["lan"]))
    return str(n)


def alloc_ip(st, proto):
    net = net_of(st, proto)
    taken = {u.get("ip") for u in users(st, proto)}
    hosts = list(net.hosts())
    for h in hosts[1:]:  # .1 — сервер
        if str(h) not in taken:
            return str(h)
    raise VpnError("В подсети %s закончились адреса" % net)


# ---------------------------------------------------------------- OpenVPN ---
def _easyrsa(*args, extra_env=None):
    env = dict(os.environ, EASYRSA_BATCH="1", EASYRSA_CERT_EXPIRE="3650", EASYRSA_CRL_DAYS="3650")
    env.pop("EASYRSA_REQ_CN", None)
    env.update(extra_env or {})
    return run(["./easyrsa", *args], cwd=EASYRSA, env=env)


def _ovpn_refresh_crl():
    _easyrsa("gen-crl")
    shutil.copy(EASYRSA + "/pki/crl.pem", OVPN + "/crl.pem")
    os.chmod(OVPN + "/crl.pem", 0o644)


def setup_openvpn_pki(st):
    shutil.rmtree(EASYRSA, ignore_errors=True)
    shutil.copytree("/usr/share/easy-rsa", EASYRSA)
    _easyrsa("init-pki")
    # EASYRSA_REQ_CN — только для CA: Easy-RSA 3.1+ запрещает его в build-*-full
    _easyrsa("build-ca", "nopass", extra_env={"EASYRSA_REQ_CN": "vpnhub-ca"})
    _easyrsa("build-server-full", "server", "nopass")
    os.makedirs(OVPN + "/ccd", exist_ok=True)
    for f in ("pki/ca.crt", "pki/issued/server.crt", "pki/private/server.key"):
        shutil.copy(os.path.join(EASYRSA, f), OVPN)
    _ovpn_refresh_crl()
    try:
        run(["openvpn", "--genkey", "secret", OVPN + "/ta.key"])
    except VpnError:
        run(["openvpn", "--genkey", "--secret", OVPN + "/ta.key"])


def render_openvpn_server(st):
    s = st["settings"]
    o = s["openvpn"]
    net = net_of(st, "openvpn")
    group = "nogroup" if run(["getent", "group", "nogroup"], check=False) else "nobody"
    lines = [
        "# Сгенерировано vpnhub — не редактируйте вручную",
        "port %d" % o["port"],
        "proto %s" % o["proto"],
        "dev tun0",
        "topology subnet",
        "server %s %s" % (net.network_address, net.netmask),
        "ca ca.crt", "cert server.crt", "key server.key",
        "dh none", "ecdh-curve prime256v1",
        "tls-auth ta.key 0", "crl-verify crl.pem", "remote-cert-tls client",
        "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC",
        "data-ciphers-fallback AES-256-CBC",
        "auth SHA256", "tls-version-min 1.2",
        "client-config-dir ccd", "client-to-client",
        "keepalive 10 60", "persist-key", "persist-tun",
        "user nobody", "group %s" % group,
        "status %s 10" % OVPN_STATUS, "status-version 2",
        "management %s %d" % OVPN_MGMT,
        "verb 3",
    ]
    if o["proto"] == "udp":
        lines.append("explicit-exit-notify 1")
    lines.append("# маршруты к LAN роутеров OpenVPN (в ядре сервера)")
    for u in users(st, "openvpn"):
        if u["kind"] == "router":
            lines.append("route %s" % mask_pair(u["lan"]))
    lines.append("# маршруты для клиентов: другие VPN-подсети и все LAN роутеров")
    for p in enabled(st):
        if p != "openvpn":
            lines.append('push "route %s"' % mask_pair(s["nets"][p]))
    for lan in router_lans(st):
        lines.append('push "route %s"' % mask_pair(lan))
    return "\n".join(lines) + "\n"


def render_ccd(st, u):
    lines = []
    if u["kind"] == "router":
        n = ipaddress.ip_network(u["lan"])
        lines.append("iroute %s" % mask_pair(u["lan"]))
        lines.append('push-remove "route %s "' % n.network_address)
    elif u.get("full_tunnel"):
        lines.append('push "redirect-gateway def1 bypass-dhcp"')
        lines += ['push "dhcp-option DNS %s"' % d for d in DNS]
    return "\n".join(lines) + "\n" if lines else ""


def _read(path):
    with open(path) as f:
        return f.read().strip()


def openvpn_client_config(st, u):
    s = st["settings"]
    name = u["name"]
    cert = _read(EASYRSA + "/pki/issued/%s.crt" % name)
    cert = cert[cert.index("-----BEGIN CERTIFICATE-----"):]
    return "\n".join([
        "client", "dev tun", "proto %s" % s["openvpn"]["proto"],
        "remote %s %d" % (s["endpoint"], s["openvpn"]["port"]),
        "resolv-retry infinite", "nobind", "persist-key", "persist-tun",
        "remote-cert-tls server",
        "ignore-unknown-option data-ciphers data-ciphers-fallback",
        "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC",
        "data-ciphers-fallback AES-256-CBC",
        "cipher AES-256-CBC", "auth SHA256", "key-direction 1", "verb 3",
        "<ca>", _read(OVPN + "/ca.crt"), "</ca>",
        "<cert>", cert, "</cert>",
        "<key>", _read(EASYRSA + "/pki/private/%s.key" % name), "</key>",
        "<tls-auth>", _read(OVPN + "/ta.key"), "</tls-auth>",
    ]) + "\n"


def openvpn_bundle(st, u):
    """tar.gz с отдельными файлами (для роутеров, где сертификаты грузятся по одному)."""
    name = u["name"]
    files = {
        "ca.crt": _read(OVPN + "/ca.crt"),
        "%s.crt" % name: _read(EASYRSA + "/pki/issued/%s.crt" % name),
        "%s.key" % name: _read(EASYRSA + "/pki/private/%s.key" % name),
        "ta.key": _read(OVPN + "/ta.key"),
        "%s.ovpn" % name: openvpn_client_config(st, u),
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for fname, content in files.items():
            data = (content.rstrip("\n") + "\n").encode()
            info = tarfile.TarInfo("%s/%s" % (name, fname))
            info.size = len(data)
            info.mode = 0o600
            info.mtime = int(time.time())
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _ovpn_mgmt(cmd):
    try:
        with socket.create_connection(OVPN_MGMT, timeout=3) as sk:
            sk.recv(4096)
            sk.sendall((cmd + "\n").encode())
            time.sleep(0.3)
            sk.sendall(b"quit\n")
    except OSError:
        pass


# -------------------------------------------------------------- WireGuard ---
def wg_keypair():
    priv = run(["wg", "genkey"]).strip()
    pub = run(["wg", "pubkey"], input=priv).strip()
    return priv, pub


def render_wg_server(st):
    s = st["settings"]
    net = net_of(st, "wireguard")
    lines = [
        "# Сгенерировано vpnhub — не редактируйте вручную",
        "[Interface]",
        "Address = %s/%d" % (server_ip(st, "wireguard"), net.prefixlen),
        "ListenPort = %d" % s["wireguard"]["port"],
        "PrivateKey = %s" % s["wireguard"]["private_key"],
        "",
    ]
    for u in users(st, "wireguard"):
        allowed = ["%s/32" % u["ip"]]
        if u["kind"] == "router":
            allowed.append(u["lan"])
        lines += [
            "# %s" % u["name"], "[Peer]",
            "PublicKey = %s" % u["wg_pub"],
            "PresharedKey = %s" % u["wg_psk"],
            "AllowedIPs = %s" % ", ".join(allowed), "",
        ]
    return "\n".join(lines)


def wg_allowed(st, u):
    if u.get("full_tunnel") and u["kind"] == "client":
        return ["0.0.0.0/0"]
    return all_vpn_nets(st) + router_lans(st, exclude=u["name"])


def router_lan_ip(u):
    """Предлагаемый IP роутера в его LAN (первый адрес) или None для /32."""
    n = ipaddress.ip_network(u["lan"])
    return str(next(n.hosts())) if n.prefixlen <= 30 else None


def wg_openwrt_script(st, u):
    """Готовый UCI-скрипт для OpenWrt (Cudy LT300 и др.) с ключами этого пользователя."""
    s = st["settings"]
    net = net_of(st, "wireguard")
    peer = "network.@wireguard_vpnhub[-1]"
    lines = [
        "# vpnhub: WireGuard для %s — вставьте в SSH-сессию роутера (ssh root@<IP роутера>)" % u["name"],
        "uci -q delete network.vpnhub",
        "while uci -q delete network.@wireguard_vpnhub[0]; do :; done",
        "uci set network.vpnhub=interface",
        "uci set network.vpnhub.proto='wireguard'",
        "uci set network.vpnhub.private_key='%s'" % u["wg_priv"],
        "uci add_list network.vpnhub.addresses='%s/%d'" % (u["ip"], net.prefixlen),
        "uci set network.vpnhub.mtu='1380'",
        "uci add network wireguard_vpnhub",
        "uci set %s.description='vpnhub'" % peer,
        "uci set %s.public_key='%s'" % (peer, s["wireguard"]["public_key"]),
        "uci set %s.preshared_key='%s'" % (peer, u["wg_psk"]),
        "uci set %s.endpoint_host='%s'" % (peer, s["endpoint"]),
        "uci set %s.endpoint_port='%d'" % (peer, s["wireguard"]["port"]),
        "uci set %s.persistent_keepalive='25'" % peer,
        "uci set %s.route_allowed_ips='1'" % peer,
    ]
    lines += ["uci add_list %s.allowed_ips='%s'" % (peer, a) for a in wg_allowed(st, u)]
    lines += [
        "# зона firewall vpn: доступ из VPN в LAN",
        "while uci -q delete firewall.vpnhub_zone; do :; done",
        "uci set firewall.vpnhub_zone=zone",
        "uci set firewall.vpnhub_zone.name='vpn'",
        "uci set firewall.vpnhub_zone.input='ACCEPT'",
        "uci set firewall.vpnhub_zone.output='ACCEPT'",
        "uci set firewall.vpnhub_zone.forward='ACCEPT'",
        "uci add_list firewall.vpnhub_zone.network='vpnhub'",
        "uci set firewall.vpnhub_f1=forwarding",
        "uci set firewall.vpnhub_f1.src='vpn'",
        "uci set firewall.vpnhub_f1.dest='lan'",
        "uci set firewall.vpnhub_f2=forwarding",
        "uci set firewall.vpnhub_f2.src='lan'",
        "uci set firewall.vpnhub_f2.dest='vpn'",
    ]
    lan_ip = router_lan_ip(u)
    if lan_ip:
        n = ipaddress.ip_network(u["lan"])
        lines += [
            "# LAN роутера = %s (после применения роутер будет доступен по http://%s)" % (u["lan"], lan_ip),
            "uci set network.lan.ipaddr='%s'" % lan_ip,
            "uci set network.lan.netmask='%s'" % n.netmask,
        ]
    lines += [
        "uci commit network",
        "uci commit firewall",
        "# при смене LAN-адреса SSH-сессия оборвётся — это нормально",
        "/etc/init.d/firewall restart",
        "/etc/init.d/network restart",
    ]
    return "\n".join(lines) + "\n"


def mikrotik_script(st, u):
    """Скрипт RouterOS 7 для роутера-пользователя (WireGuard / L2TP / PPTP)."""
    s = st["settings"]
    routes = [n for n in all_vpn_nets(st) + router_lans(st, exclude=u["name"])]
    if u["proto"] == "wireguard":
        iface = "wg-vpnhub"
        net = net_of(st, "wireguard")
        routes = [n for n in routes if n != s["nets"]["wireguard"]]  # своя подсеть — connected
        lines = [
            "# vpnhub: WireGuard для %s — вставьте в Terminal (WinBox / SSH), RouterOS 7" % u["name"],
            '/interface wireguard add name=%s private-key="%s" mtu=1380 comment=vpnhub' % (iface, u["wg_priv"]),
            '/interface wireguard peers add interface=%s public-key="%s" preshared-key="%s" '
            'endpoint-address=%s endpoint-port=%d allowed-address=%s persistent-keepalive=25s comment=vpnhub'
            % (iface, s["wireguard"]["public_key"], u["wg_psk"], s["endpoint"], s["wireguard"]["port"],
               ",".join(wg_allowed(st, u))),
            "/ip address add address=%s/%d interface=%s comment=vpnhub" % (u["ip"], net.prefixlen, iface),
        ]
    elif u["proto"] in ("l2tp", "pptp"):
        iface = "%s-vpnhub" % u["proto"]
        if u["proto"] == "l2tp":
            lines = [
                "# vpnhub: L2TP/IPsec для %s — вставьте в Terminal (WinBox / SSH)" % u["name"],
                '/interface l2tp-client add name=%s connect-to=%s user="%s" password="%s" use-ipsec=yes '
                'ipsec-secret="%s" add-default-route=no allow=mschap2 disabled=no comment=vpnhub'
                % (iface, s["endpoint"], u["name"], u["password"], s["l2tp"]["psk"]),
            ]
        else:
            lines = [
                "# vpnhub: PPTP для %s — вставьте в Terminal (WinBox / SSH)" % u["name"],
                '/interface pptp-client add name=%s connect-to=%s user="%s" password="%s" '
                'add-default-route=no allow=mschap2 disabled=no comment=vpnhub'
                % (iface, s["endpoint"], u["name"], u["password"]),
            ]
    else:
        return None
    lines += ["/ip route add dst-address=%s gateway=%s comment=vpnhub" % (n, iface) for n in routes]
    lines += [
        "# firewall: разрешить доступ из VPN к роутеру и в LAN (правила ставятся первыми)",
        "/ip firewall filter add chain=input in-interface=%s action=accept comment=vpnhub-in" % iface,
        "/ip firewall filter add chain=forward in-interface=%s action=accept comment=vpnhub-fwd" % iface,
        '/ip firewall filter move [find comment="vpnhub-in"] destination=0',
        '/ip firewall filter move [find comment="vpnhub-fwd"] destination=0',
    ]
    return "\n".join(lines) + "\n"


def wg_client_config(st, u):
    s = st["settings"]
    net = net_of(st, "wireguard")
    allowed = wg_allowed(st, u)
    lines = [
        "[Interface]",
        "PrivateKey = %s" % u["wg_priv"],
        "Address = %s/%d" % (u["ip"], net.prefixlen),
    ]
    if u["kind"] == "client":
        lines.append("DNS = %s" % ", ".join(DNS))
    lines += [
        "MTU = 1380",
        "",
        "[Peer]",
        "PublicKey = %s" % s["wireguard"]["public_key"],
        "PresharedKey = %s" % u["wg_psk"],
        "Endpoint = %s:%d" % (s["endpoint"], s["wireguard"]["port"]),
        "AllowedIPs = %s" % ", ".join(allowed),
        "PersistentKeepalive = 25",
    ]
    return "\n".join(lines) + "\n"


def _wg_apply(st, changed):
    if run(["wg", "show", "wg0"], check=False) == "":
        run(["systemctl", "restart", "wg-quick@wg0"])
        return
    if changed:
        stripped = run(["wg-quick", "strip", "wg0"])
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write(stripped)
        try:
            run(["wg", "syncconf", "wg0", f.name])
        finally:
            os.unlink(f.name)
    for u in users(st, "wireguard"):
        if u["kind"] == "router":
            run(["ip", "route", "replace", u["lan"], "dev", "wg0"], check=False)


# ------------------------------------------------------------- L2TP / PPTP ---
def render_chap(st):
    lines = ["# Сгенерировано vpnhub — не редактируйте вручную",
             "# client  server  secret  IP"]
    for u in st["users"]:
        if u["proto"] in ("l2tp", "pptp"):
            server = "l2tpd" if u["proto"] == "l2tp" else "pptpd"
            lines.append('"%s" %s "%s" %s' % (u["name"], server, u["password"], u["ip"]))
    return "\n".join(lines) + "\n"


def render_ppp_routes(st):
    return "".join("%s %s\n" % (u["ip"], u["lan"]) for u in st["users"]
                   if u["proto"] in ("l2tp", "pptp") and u["kind"] == "router")


def ppp_sessions():
    """{peer_ip: iface} активных PPP-интерфейсов."""
    res = {}
    for line in run(["ip", "-o", "-4", "addr", "show"], check=False).splitlines():
        m = re.search(r"^\d+:\s+(ppp\d+)\s+inet \S+ peer ([\d.]+)", line)
        if m:
            res[m.group(2)] = m.group(1)
    return res


def _ppp_kill(ip):
    iface = ppp_sessions().get(ip)
    if not iface:
        return
    try:
        with open("/var/run/%s.pid" % iface) as f:
            os.kill(int(f.read().split()[0]), 15)
    except (OSError, ValueError):
        pass


def render_ipsec(st):
    return """# Сгенерировано vpnhub — L2TP/IPsec (IKEv1, PSK)
config setup
    uniqueids=no

conn L2TP-PSK
    keyexchange=ikev1
    authby=secret
    type=transport
    left=%any
    leftprotoport=17/1701
    right=%any
    rightprotoport=17/%any
    auto=add
    ike=aes256-sha2_256-modp2048,aes128-sha2_256-modp2048,aes256-sha1-modp2048,aes128-sha1-modp2048,aes256-sha1-modp1024,aes128-sha1-modp1024,3des-sha1-modp1024
    esp=aes256-sha2_256,aes128-sha2_256,aes256-sha1,aes128-sha1,3des-sha1
    dpddelay=30
    dpdtimeout=120
    dpdaction=clear
    rekey=no
"""


def setup_l2tp(st):
    net = server_ip(st, "l2tp")
    for p in ("/etc/ipsec.conf", "/etc/ipsec.secrets", "/etc/xl2tpd/xl2tpd.conf"):
        backup_once(p)
    write("/etc/ipsec.conf", render_ipsec(st))
    write("/etc/ipsec.secrets", '%%any %%any : PSK "%s"\n' % st["settings"]["l2tp"]["psk"], 0o600)
    write("/etc/xl2tpd/xl2tpd.conf", """[global]
port = 1701

[lns default]
assign ip = no
require chap = yes
refuse pap = yes
require authentication = yes
name = l2tpd
pppoptfile = /etc/ppp/options.xl2tpd
length bit = yes
""")
    write("/etc/ppp/options.xl2tpd", """name l2tpd
%s:
auth
require-mschap-v2
refuse-pap
refuse-chap
refuse-mschap
noccp
nodefaultroute
lock
mtu 1280
mru 1280
lcp-echo-failure 4
lcp-echo-interval 30
connect-delay 5000
%s
""" % (net, "\n".join("ms-dns %s" % d for d in DNS)))


def setup_pptp(st):
    backup_once("/etc/pptpd.conf")
    write("/etc/pptpd.conf", """# Сгенерировано vpnhub
option /etc/ppp/options.pptpd
delegate
connections 100
""")
    write("/etc/ppp/options.pptpd", """name pptpd
%s:
refuse-pap
refuse-chap
refuse-mschap
require-mschap-v2
require-mppe-128
nodefaultroute
lock
nobsdcomp
novj
novjccomp
nologfd
mtu 1400
mru 1400
%s
""" % (server_ip(st, "pptp"), "\n".join("ms-dns %s" % d for d in DNS)))


PPP_IPUP = """#!/bin/sh
# vpnhub: маршрут к LAN роутера, подключённого по L2TP/PPTP
[ -f %s ] || exit 0
while read -r ip net; do
  [ "$ip" = "$PPP_REMOTE" ] && ip route replace "$net" dev "$PPP_IFACE"
done < %s
exit 0
""" % (PPP_ROUTES, PPP_ROUTES)


# --------------------------------------------------------------- firewall ---
def _ipt(*args, table="filter", check=True):
    return run(["iptables", "-t", table, *args], check=check)


def _chain(table, chain, parent):
    _ipt("-N", chain, table=table, check=False)
    _ipt("-F", chain, table=table)
    if subprocess.run(["iptables", "-t", table, "-C", parent, "-j", chain], capture_output=True).returncode != 0:
        _ipt("-I", parent, "1", "-j", chain, table=table)


def apply_firewall(st):
    s = st["settings"]
    wan = wan_iface()
    vpn_nets = all_vpn_nets(st)
    _chain("filter", "VPNHUB-IN", "INPUT")
    _chain("filter", "VPNHUB-FWD", "FORWARD")
    _chain("nat", "VPNHUB-NAT", "POSTROUTING")
    _chain("mangle", "VPNHUB-MSS", "FORWARD")

    rules = []
    if "openvpn" in enabled(st):
        rules.append(["-p", s["openvpn"]["proto"], "--dport", str(s["openvpn"]["port"])])
    if "wireguard" in enabled(st):
        rules.append(["-p", "udp", "--dport", str(s["wireguard"]["port"])])
    if "l2tp" in enabled(st):
        rules.append(["-p", "udp", "-m", "multiport", "--dports", "500,4500"])
        rules.append(["-p", "udp", "--dport", "1701", "-m", "policy", "--dir", "in", "--pol", "ipsec"])
    if "pptp" in enabled(st):
        rules.append(["-p", "tcp", "--dport", "1723"])
        rules.append(["-p", "gre"])
    for r in rules:
        _ipt("-A", "VPNHUB-IN", *r, "-j", "ACCEPT")
    if "l2tp" in enabled(st):
        _ipt("-A", "VPNHUB-IN", "-p", "udp", "--dport", "1701", "-j", "DROP")
    panel = str(s["panel_port"])
    if s.get("panel_vpn_only"):
        for n in vpn_nets:
            _ipt("-A", "VPNHUB-IN", "-s", n, "-p", "tcp", "--dport", panel, "-j", "ACCEPT")
        _ipt("-A", "VPNHUB-IN", "-p", "tcp", "--dport", panel, "-j", "DROP")
    else:
        _ipt("-A", "VPNHUB-IN", "-p", "tcp", "--dport", panel, "-j", "ACCEPT")

    _ipt("-A", "VPNHUB-FWD", "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")
    for iface in ("tun+", "wg+", "ppp+"):
        _ipt("-A", "VPNHUB-FWD", "-i", iface, "-j", "ACCEPT")
    for n in vpn_nets:
        _ipt("-A", "VPNHUB-NAT", "-s", n, "-o", wan, "-j", "MASQUERADE", table="nat")
    _ipt("-A", "VPNHUB-MSS", "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN",
         "-j", "TCPMSS", "--clamp-mss-to-pmtu", table="mangle")


# ------------------------------------------------------------------ apply ---
def apply(st):
    """Перегенерировать все конфиги из state и применить изменения."""
    en = enabled(st)
    if "openvpn" in en:
        changed = write(OVPN + "/server.conf", render_openvpn_server(st))
        ccd = OVPN + "/ccd"
        os.makedirs(ccd, exist_ok=True)
        wanted = {}
        for u in users(st, "openvpn"):
            c = render_ccd(st, u)
            if c:
                wanted[u["name"]] = c
        for f in os.listdir(ccd):
            if f not in wanted:
                os.unlink(os.path.join(ccd, f))
        for name, c in wanted.items():
            write(os.path.join(ccd, name), c)
        if changed:
            run(["systemctl", "restart", "openvpn-server@server"])
    if "wireguard" in en:
        changed = write(WG_CONF, render_wg_server(st), 0o600)
        _wg_apply(st, changed)
    if "l2tp" in en or "pptp" in en:
        write(CHAP, render_chap(st), 0o600)
        write(PPP_ROUTES, render_ppp_routes(st))
        sessions = ppp_sessions()
        for u in st["users"]:
            if u["proto"] in ("l2tp", "pptp") and u["kind"] == "router" and u["ip"] in sessions:
                run(["ip", "route", "replace", u["lan"], "dev", sessions[u["ip"]]], check=False)
    apply_firewall(st)


# ------------------------------------------------------------------- init ---
def init(endpoint=None, protos=None, ovpn_port=1194, ovpn_proto="udp", wg_port=51820,
         panel_port=8443, nets=None):
    from werkzeug.security import generate_password_hash

    if os.path.exists(STATE):
        raise VpnError("Уже инициализировано (%s)" % STATE)
    protos = protos or list(PROTOS)
    nets = dict(DEFAULT_NETS, **(nets or {}))

    # apt сразу запускает xl2tpd/pptpd/strongswan — останавливаем, чтобы проверить порты честно
    for unit in ("xl2tpd", "pptpd", ipsec_unit(), "openvpn-server@server", "wg-quick@wg0"):
        run(["systemctl", "stop", unit], check=False)

    existing = used_routes()
    for p in protos:
        n = ipaddress.ip_network(nets[p])
        for e in existing:
            if n.overlaps(e):
                raise VpnError("Подсеть %s для %s уже используется на сервере (%s). "
                               "Укажите другую через --%s-net" % (n, PROTOS[p], e, p))
    checks = []
    if "openvpn" in protos:
        checks.append((ovpn_port, ovpn_proto, "OpenVPN"))
    if "wireguard" in protos:
        checks.append((wg_port, "udp", "WireGuard"))
    if "l2tp" in protos:
        checks += [(500, "udp", "IPsec"), (4500, "udp", "IPsec"), (1701, "udp", "L2TP")]
    if "pptp" in protos:
        checks.append((1723, "tcp", "PPTP"))
    for port, proto, what in checks:
        if port_busy(port, proto):
            raise VpnError("Порт %d/%s (%s) уже занят другим процессом" % (port, proto, what))

    endpoint = endpoint or detect_public_ip()
    if not endpoint:
        raise VpnError("Не удалось определить внешний IP, укажите --endpoint")

    admin_password = gen_password()
    st = {
        "version": 1,
        "settings": {
            "endpoint": endpoint,
            "enabled": protos,
            "nets": nets,
            "panel_port": panel_port,
            "panel_vpn_only": False,
            "admin_hash": generate_password_hash(admin_password),
            "secret_key": secrets.token_hex(32),
            "openvpn": {"port": ovpn_port, "proto": ovpn_proto},
            "wireguard": {"port": wg_port},
            "l2tp": {"psk": gen_password(20)},
        },
        "users": [],
    }
    write("/etc/sysctl.d/99-vpnhub.conf", "net.ipv4.ip_forward=1\n")
    run(["sysctl", "-q", "-p", "/etc/sysctl.d/99-vpnhub.conf"])

    if "openvpn" in protos:
        setup_openvpn_pki(st)
    if "wireguard" in protos:
        priv, pub = wg_keypair()
        st["settings"]["wireguard"].update(private_key=priv, public_key=pub)
    if "l2tp" in protos:
        setup_l2tp(st)
    if "pptp" in protos:
        setup_pptp(st)
    if "l2tp" in protos or "pptp" in protos:
        backup_once(CHAP)
        write("/etc/ppp/ip-up.d/vpnhub", PPP_IPUP, 0o755)

    save(st)
    apply(st)
    for unit in services(st):
        run(["systemctl", "enable", unit], check=False)
        run(["systemctl", "restart", unit], check=False)
    return st, admin_password


def services(st):
    res = []
    en = enabled(st)
    if "openvpn" in en:
        res.append("openvpn-server@server")
    if "wireguard" in en:
        res.append("wg-quick@wg0")
    if "l2tp" in en:
        res += [ipsec_unit(), "xl2tpd"]
    if "pptp" in en:
        res.append("pptpd")
    return res


def ipsec_unit():
    for unit in ("strongswan-starter", "strongswan", "ipsec"):
        out = run(["systemctl", "list-unit-files", unit + ".service", "--no-legend"], check=False)
        if out.strip():
            return unit
    return "strongswan-starter"


# ------------------------------------------------------------------ users ---
def add_user(name, proto, kind="client", lan=None, full_tunnel=False, password=None, model=None):
    with locked():
        st = load()
        if not NAME_RE.match(name or ""):
            raise VpnError("Имя: латиница, цифры, '-', '_' (до 32 символов)")
        if proto not in PROTOS:
            raise VpnError("Неизвестный протокол: %s" % proto)
        if proto not in enabled(st):
            raise VpnError("%s отключён на этом сервере" % PROTOS[proto])
        if any(u["name"] == name for u in st["users"]):
            raise VpnError("Пользователь '%s' уже существует" % name)
        if kind not in ("client", "router"):
            raise VpnError("Тип: client или router")
        u = {"name": name, "proto": proto, "kind": kind, "created": int(time.time()),
             "full_tunnel": bool(full_tunnel) and kind == "client"}
        if model:
            u["model"] = model
        if kind == "router":
            if not lan:
                raise VpnError("Для роутера укажите LAN-подсеть")
            u["lan"] = validate_lan(st, lan)

        if proto == "openvpn":
            for leftover in ("pki/reqs/%s.req", "pki/private/%s.key", "pki/issued/%s.crt"):
                p = os.path.join(EASYRSA, leftover % name)
                if os.path.exists(p):
                    os.unlink(p)
            _easyrsa("build-client-full", name, "nopass")
        elif proto == "wireguard":
            u["ip"] = alloc_ip(st, proto)
            u["wg_priv"], u["wg_pub"] = wg_keypair()
            u["wg_psk"] = run(["wg", "genpsk"]).strip()
        else:
            if password and not PPP_PASS_RE.match(password):
                raise VpnError("Пароль: 8–64 символа, латиница, цифры, !@#%^*_+=.,:-")
            u["ip"] = alloc_ip(st, proto)
            u["password"] = password or gen_password()

        st["users"].append(u)
        save(st)
        apply(st)
        return u


def delete_user(name):
    with locked():
        st = load()
        u = get_user(st, name)
        st["users"].remove(u)
        save(st)
        if u["proto"] == "openvpn":
            try:
                _easyrsa("revoke", name)
            except VpnError:
                pass  # сертификат уже отозван/отсутствует
            _ovpn_refresh_crl()
            _ovpn_mgmt("kill %s" % name)
        apply(st)
        if u["proto"] == "wireguard" and u["kind"] == "router":
            run(["ip", "route", "del", u["lan"], "dev", "wg0"], check=False)
        if u["proto"] in ("l2tp", "pptp"):
            _ppp_kill(u["ip"])


def update_settings(**kw):
    with locked():
        st = load()
        st["settings"].update(kw)
        save(st)
        apply_firewall(st)
        return st


def set_admin_password(password):
    from werkzeug.security import generate_password_hash
    if len(password) < 8:
        raise VpnError("Пароль должен быть не короче 8 символов")
    update_settings(admin_hash=generate_password_hash(password))


# ----------------------------------------------------------------- status ---
def service_status(st):
    res = []
    for unit in services(st):
        active = run(["systemctl", "is-active", unit], check=False).strip()
        res.append({"unit": unit, "active": active == "active", "state": active})
    return res


def online(st):
    """{name: {"addr": реальный адрес, "vip": VPN-IP, "since": ...}}"""
    res = {}
    try:
        with open(OVPN_STATUS) as f:
            for line in f:
                p = line.strip().split(",")
                if p[0] == "CLIENT_LIST" and len(p) > 7:
                    res[p[1]] = {"addr": p[2].rsplit(":", 1)[0], "vip": p[3], "since": p[7]}
    except OSError:
        pass
    if "wireguard" in enabled(st):
        by_pub = {u["wg_pub"]: u for u in users(st, "wireguard")}
        now = time.time()
        lines = run(["wg", "show", "wg0", "dump"], check=False).splitlines()[1:]
        for line in lines:
            p = line.split("\t")
            if len(p) >= 8 and p[0] in by_pub and p[4] != "0" and now - int(p[4]) < 180:
                u = by_pub[p[0]]
                res[u["name"]] = {"addr": p[2].rsplit(":", 1)[0], "vip": u["ip"],
                                  "since": time.strftime("%H:%M:%S", time.localtime(int(p[4])))}
    sess = ppp_sessions()
    for u in st["users"]:
        if u["proto"] in ("l2tp", "pptp") and u["ip"] in sess:
            res[u["name"]] = {"addr": "", "vip": u["ip"], "since": sess[u["ip"]]}
    return res
