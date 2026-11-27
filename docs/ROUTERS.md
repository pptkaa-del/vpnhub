# Настройка роутеров и клиентов

Пункты меню зависят от версии прошивки — ориентируйтесь на смысл полей.

## Общие правила для любого роутера

1. **Уникальная LAN-подсеть.** Смените `192.168.1.0/24` / `192.168.0.0/24` на
   свою для каждого объекта: `192.168.50.0/24`, `192.168.60.0/24`… Ту же подсеть
   укажите в панели при создании роутера.
2. **Не делайте VPN шлюзом по умолчанию** на роутере (снимите «Default gateway»,
   «Route all traffic», «Использовать для выхода в интернет»).
3. **Firewall роутера** должен пропускать трафик из VPN-интерфейса в LAN.
4. У устройств за роутером шлюз — сам роутер (при DHCP так и есть).

| Протокол | Что лучше для 4G-роутера |
|---|---|
| WireGuard | ⭐ Быстрый, лёгкий для слабого CPU, мгновенно переподключается |
| OpenVPN | Надёжный, есть почти везде; на слабых роутерах медленнее |
| L2TP/IPsec | Есть в любом бытовом роутере; PSK общий для всех |
| PPTP | Только если ничего другого нет — небезопасен |

---

## Cudy (LT300, LT400, LT500, WR-серии)

Прошивка Cudy основана на OpenWrt. Раздел **VPN** есть в большинстве моделей,
набор протоколов зависит от аппаратной версии — обновите прошивку на cudy.com.

### WireGuard
1. Панель vpnhub: роутер, протокол WireGuard → скачайте `<имя>.conf`.
2. Cudy: **VPN → WireGuard** (или **VPN → VPN Client**, Protocol: WireGuard).
3. Импортируйте `.conf` или заполните поля из него:
   Private Key, Address, Peer Public Key, Pre-shared Key, Endpoint (IP:51820),
   Allowed IPs, Persistent Keepalive = 25.
4. Если есть переключатель «Default route / Global» — **выключите**.
5. Включите клиент, статус — Connected.

### OpenVPN
**VPN → OpenVPN Client** → загрузите `<имя>.ovpn` → Enable.

### L2TP/IPsec и PPTP
**VPN → VPN Client** → Protocol L2TP (или PPTP): Server = IP сервера,
Username/Password из панели, для L2TP включите IPsec и введите PSK.

### Если Connected, но LAN не видна
Стоковая прошивка может не пропускать входящий трафик из VPN в LAN.
Варианты: обновить прошивку; включить в разделе VPN опцию вроде
«Allow access from VPN» / «Remote access»; прошить OpenWrt (если ваша
аппаратная версия поддерживается); поставить за роутером Raspberry Pi
как VPN-клиент.

---

## Teltonika (RUT950, RUT240, RUT955, RUTX)

### OpenVPN
**Services → VPN → OpenVPN** → Add (role Client) → Edit.
- Новые прошивки: «Upload OpenVPN config file» → `<имя>.ovpn`.
- Вручную (файлы из архива «Файлы по отдельности»): TUN, UDP, порт 1194,
  LZO none, Encryption AES-256-CBC, Authentication TLS, Remote host = IP
  сервера, HMAC tls-auth, ключ `ta.key`, **key direction 1**, CA `ca.crt`,
  Client certificate `<имя>.crt`, Client key `<имя>.key`.

### WireGuard (RutOS 7.x)
**Services → VPN → WireGuard** → Add → Private key, IP address из конфига;
Peers → Add: Public key, Preshared key, Endpoint host/port, Allowed IPs,
Persistent keepalive 25. Снимите «Route allowed IPs» только если
маршруты конфликтуют.

### L2TP / PPTP
**Services → VPN → L2TP (PPTP)** → role Client → Server, Username, Password;
для L2TP/IPsec дополнительно **Services → VPN → IPsec** (PSK, transport mode)
— на RutOS проще использовать WireGuard или OpenVPN.

### Firewall
**Network → Firewall → Zones**: у зоны VPN Forward = Accept и разрешён
forward в `lan`.

---

## Keenetic

- **WireGuard:** Интернет → Другие подключения → WireGuard → «Загрузить из файла».
  В настройках подключения включите «Использовать для выхода в интернет» — **выкл.**
- **L2TP/IPsec, PPTP, OpenVPN:** Интернет → Другие подключения → VPN-подключения → Добавить.
  OpenVPN — вставить содержимое `.ovpn`.
- Сетевые правила → Межсетевой экран → для VPN-интерфейса разрешите входящий
  трафик (правило «Разрешить» для источника 10.0.0.0/8).

## MikroTik (RouterOS 7)

```
/interface wireguard add name=wg-vpnhub private-key="<PrivateKey из конфига>"
/interface wireguard peers add interface=wg-vpnhub public-key="<PublicKey>" \
    preshared-key="<PresharedKey>" endpoint-address=203.0.113.10 endpoint-port=51820 \
    allowed-address=10.8.0.0/24,10.9.0.0/24,10.10.0.0/24,10.11.0.0/24 persistent-keepalive=25s
/ip address add address=10.9.0.X/24 interface=wg-vpnhub
/ip firewall filter add chain=forward in-interface=wg-vpnhub action=accept place-before=0
```
`allowed-address` и адрес берите из скачанного конфига.

## OpenWrt

```
opkg update && opkg install wireguard-tools luci-proto-wireguard
```
LuCI → Network → Interfaces → Add new interface → Protocol WireGuard VPN →
«Load configuration…» → вставьте `.conf`. На вкладке Peers включите «Route
Allowed IPs». Firewall: интерфейс в новую зону `vpn`, forward `vpn → lan` = accept.

---

## Клиенты (ваш ПК, телефон)

| ОС | WireGuard | OpenVPN | L2TP/IPsec |
|---|---|---|---|
| Windows | приложение WireGuard → Import from file | OpenVPN Connect / OpenVPN GUI | встроенный: Параметры → VPN → L2TP/IPsec с общим ключом |
| macOS | WireGuard из App Store | OpenVPN Connect, Tunnelblick | — (Apple убрала L2TP) |
| Android | WireGuard → скан QR | OpenVPN Connect | встроенный (на Android 12+ может отсутствовать) |
| iOS | WireGuard → скан QR | OpenVPN Connect | — (iOS 16+ без L2TP) |
| Linux | `wg-quick up ./laptop.conf` | `openvpn --config laptop.ovpn` | `network-manager-l2tp` |

**Windows + L2TP за NAT** (почти всегда): один раз выполните от администратора и перезагрузитесь:
```
reg add HKLM\SYSTEM\CurrentControlSet\Services\PolicyAgent /v AssumeUDPEncapsulationContextOnSendRule /t REG_DWORD /d 2 /f
```
Маршрут к LAN роутера для L2TP/PPTP-клиента Windows (если не используете шлюз удалённой сети):
```
route add 192.168.60.0 mask 255.255.255.0 10.10.0.1
```
