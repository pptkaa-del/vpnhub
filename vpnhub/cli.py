"""vpnhub — командная строка. Те же действия, что и в веб-панели."""
import argparse
import os
import sys

from . import core

PROTO_HELP = "openvpn | wireguard | l2tp | pptp"


def cmd_init(a):
    protos = [p for p in core.PROTOS if not getattr(a, "no_" + p)]
    if not protos:
        raise core.VpnError("Нужно включить хотя бы один протокол")
    nets = {p: getattr(a, p + "_net") for p in core.PROTOS if getattr(a, p + "_net")}
    st, pw = core.init(endpoint=a.endpoint, protos=protos, ovpn_port=a.ovpn_port,
                       ovpn_proto=a.ovpn_proto, wg_port=a.wg_port, panel_port=a.panel_port, nets=nets)
    s = st["settings"]
    print("\n=== vpnhub установлен ===")
    print("Веб-панель:   https://%s:%d" % (s["endpoint"], s["panel_port"]))
    print("Логин:        admin")
    print("Пароль:       %s" % pw)
    if "l2tp" in protos:
        print("L2TP PSK:     %s" % s["l2tp"]["psk"])
    print("Протоколы:    %s" % ", ".join(core.PROTOS[p] for p in protos))
    print("\nСохраните пароль! Сменить: vpnhub passwd")


def cmd_add(a):
    u = core.add_user(a.name, a.proto, kind="router" if a.router else "client",
                      lan=a.router, full_tunnel=a.full, password=a.password, nat=a.nat, peer_access=a.peer)
    print("Создан: %s (%s, %s)" % (u["name"], core.PROTOS[u["proto"]], "роутер " + u["lan"] if a.router else "клиент"))
    if u.get("nat"):
        print("NAT: %s доступна через VPN как %s (порт сервера %s)" % (u["lan"], u["vnet"], core.user_port(core.load(), u) or "общий"))
    cmd_show(argparse.Namespace(name=a.name))


def cmd_del(a):
    core.delete_user(a.name)
    print("Удалён: %s" % a.name)


def cmd_list(a):
    st = core.load()
    on = core.online(st)
    if not st["users"]:
        print("Пользователей нет. Добавить: vpnhub add <имя> --proto wireguard")
        return
    print("%-20s %-11s %-22s %-14s %s" % ("ИМЯ", "ПРОТОКОЛ", "ТИП", "VPN-IP", "СТАТУС"))
    for u in st["users"]:
        kind = ("роутер %s→%s" % (u["lan"], u["vnet"]) if u.get("nat") else "роутер " + u["lan"]) if u["kind"] == "router" else (("клиент" + (" +весь интернет" if u.get("full_tunnel") else "") + (" +полный туннель" if u.get("peer_access") else "")))
        o = on.get(u["name"])
        print("%-20s %-11s %-22s %-14s %s" % (u["name"], core.PROTOS[u["proto"]], kind,
                                             (o or {}).get("vip") or u.get("ip", "авто"),
                                             "online " + o["addr"] if o else "-"))


def cmd_show(a):
    st = core.load()
    u = core.get_user(st, a.name)
    s = st["settings"]
    if u["proto"] == "openvpn":
        print(core.openvpn_client_config(st, u))
    elif u["proto"] == "wireguard":
        print(core.wg_client_config(st, u))
    else:
        print("Сервер:   %s" % s["endpoint"])
        print("Протокол: %s" % core.PROTOS[u["proto"]])
        print("Логин:    %s" % u["name"])
        print("Пароль:   %s" % u["password"])
        if u["proto"] == "l2tp":
            print("PSK:      %s" % s["l2tp"]["psk"])


def cmd_export(a):
    st = core.load()
    u = core.get_user(st, a.name)
    os.makedirs(a.out, exist_ok=True)
    if u["proto"] == "openvpn":
        path = os.path.join(a.out, u["name"] + ".tar.gz")
        with open(path, "wb") as f:
            f.write(core.openvpn_bundle(st, u))
    elif u["proto"] == "wireguard":
        path = os.path.join(a.out, u["name"] + ".conf")
        with open(path, "w") as f:
            f.write(core.wg_client_config(st, u))
    else:
        raise core.VpnError("Для L2TP/PPTP файла нет — используйте: vpnhub show %s" % u["name"])
    os.chmod(path, 0o600)
    print(path)


def cmd_passwd(a):
    pw = a.password or core.gen_password()
    core.set_admin_password(pw)
    print("Новый пароль admin: %s" % pw)


def cmd_status(a):
    st = core.load()
    for s in core.service_status(st):
        print("%-28s %s" % (s["unit"], s["state"]))


def cmd_apply(a):
    with core.locked():
        core.apply(core.load())
    print("OK")


def main(argv=None):
    if os.geteuid() != 0:
        sys.exit("Запустите от root (sudo).")
    ap = argparse.ArgumentParser(prog="vpnhub", description="OpenVPN + WireGuard + L2TP/IPsec + PPTP на одном сервере")
    sp = ap.add_subparsers(dest="cmd", required=True)

    p = sp.add_parser("init", help="первичная настройка сервера (вызывается из install.sh)")
    p.add_argument("--endpoint", help="внешний IP или домен (по умолчанию — автоопределение)")
    p.add_argument("--ovpn-port", type=int, default=1194)
    p.add_argument("--ovpn-proto", choices=["udp", "tcp"], default="udp")
    p.add_argument("--wg-port", type=int, default=51820)
    p.add_argument("--panel-port", type=int, default=8443)
    for proto in core.PROTOS:
        p.add_argument("--no-" + proto, action="store_true", help="не включать " + core.PROTOS[proto])
        p.add_argument("--%s-net" % proto, help="VPN-подсеть %s (по умолчанию %s)" % (core.PROTOS[proto], core.DEFAULT_NETS[proto]))
    p.set_defaults(fn=cmd_init)

    p = sp.add_parser("add", help="добавить клиента или роутер")
    p.add_argument("name")
    p.add_argument("--proto", required=True, choices=list(core.PROTOS), help=PROTO_HELP)
    p.add_argument("--router", metavar="LAN", help="это роутер с LAN-подсетью, например 192.168.50.0/24")
    p.add_argument("--full", action="store_true", help="весь трафик клиента через VPN (OpenVPN/WireGuard)")
    p.add_argument("--nat", action="store_true", help="NAT-режим: одинаковая LAN на многих роутерах (виртуальная подсеть 10.100.N.0/24)")
    p.add_argument("--peer", action="store_true", help="«Полный туннель»: связь с другими компьютерами, у которых он тоже включён")
    p.add_argument("--password", help="пароль для L2TP/PPTP (по умолчанию — случайный)")
    p.set_defaults(fn=cmd_add)

    p = sp.add_parser("del", help="удалить (отозвать доступ)")
    p.add_argument("name")
    p.set_defaults(fn=cmd_del)

    sp.add_parser("list", help="список пользователей и кто online").set_defaults(fn=cmd_list)

    p = sp.add_parser("show", help="показать конфиг / логин-пароль")
    p.add_argument("name")
    p.set_defaults(fn=cmd_show)

    p = sp.add_parser("export", help="сохранить конфиг в файл")
    p.add_argument("name")
    p.add_argument("-o", "--out", default="/root/vpnhub-clients")
    p.set_defaults(fn=cmd_export)

    p = sp.add_parser("passwd", help="сменить пароль admin веб-панели")
    p.add_argument("password", nargs="?")
    p.set_defaults(fn=cmd_passwd)

    sp.add_parser("panel-public", help="снова открыть веб-панель из интернета").set_defaults(
        fn=lambda a: (core.update_settings(panel_vpn_only=False), print("Панель доступна из интернета")))
    p = sp.add_parser("extra", help="доп. подсети роутера (без аргументов-подсетей — очистить)")
    p.add_argument("name")
    p.add_argument("nets", nargs="*", metavar="CIDR", help="например 10.178.0.0/16")
    p.set_defaults(fn=lambda a: print("Доп. подсети %s: %s" % (a.name, ", ".join(core.set_extra_nets(a.name, a.nets)) or "нет")))
    sp.add_parser("status", help="состояние служб").set_defaults(fn=cmd_status)
    # служебная: вызывается OpenVPN (up) и wg-quick (PostUp) туннелей NAT-роутеров
    p = sp.add_parser("nat-up", help=argparse.SUPPRESS)
    p.add_argument("iface")
    p.add_argument("rest", nargs="*")
    p.set_defaults(fn=lambda a: core.nat_up(a.iface))
    sp.add_parser("apply", help="перегенерировать конфиги и правила firewall").set_defaults(fn=cmd_apply)

    a = ap.parse_args(argv)
    try:
        a.fn(a)
    except core.VpnError as e:
        sys.exit("Ошибка: %s" % e)


if __name__ == "__main__":
    main()
