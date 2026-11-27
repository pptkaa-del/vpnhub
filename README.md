# vpnhub

**OpenVPN + WireGuard + L2TP/IPsec + PPTP на одном VDS — установка одной командой и управление через веб-панель.**

Создан для удалённого доступа к устройствам за 4G/LTE-роутерами с «серым» IP
(Teltonika RUT950, Cudy LT300, Keenetic, MikroTik, OpenWrt…): роутер подключается
к серверу по любому поддерживаемому протоколу, а вы — по любому другому, и
видите его локальную сеть.

```
 ПК (WireGuard) ──┐                       ┌── RUT950 (OpenVPN) ── 192.168.50.0/24
 Телефон (L2TP) ──┼──▶  VDS: vpnhub  ◀────┼── Cudy LT300 (WireGuard) ── 192.168.60.0/24
 Ноутбук (OVPN) ──┘    веб-панель :8443   └── Keenetic (L2TP) ── 192.168.70.0/24
```

## Возможности

- 4 протокола на одном сервере, каждый можно отключить.
- **Веб-панель** (HTTPS): пользователи и роутеры, online-статус, скачивание
  `.ovpn` / `.conf`, QR-код для WireGuard на телефоне, логины/пароли L2TP/PPTP,
  перезапуск служб, смена пароля.
- **Мастер «＋ Роутер Cudy»** (LT300/LT400/LT500): выбор стоковой прошивки (OpenVPN)
  или OpenWrt (WireGuard), доступ ко всей сети или к одному устройству без смены его IP,
  пошаговая инструкция с вашими данными и готовый UCI-скрипт для OpenWrt.
- 📄 Иллюстрированная инструкция Cudy LT300: [docs/Cudy-LT300-vpnhub.pdf](docs/Cudy-LT300-vpnhub.pdf)
- **Раздел «Инструкции»**: для каждого роутера — пошаговая настройка с вашими данными
  для Cudy, Teltonika, Keenetic, MikroTik и OpenWrt, готовые скрипты для MikroTik
  (WireGuard / L2TP / PPTP) и OpenWrt (WireGuard), таблица «какой протокол выбрать».
- **Роутеры с LAN-подсетью** для любого протокола: маршрутизация настраивается
  автоматически, клиенты любого протокола видят LAN всех роутеров.
- Клиенты: раздельный туннель (только VPN и LAN роутеров) или весь трафик через VPN.
- Отзыв доступа с мгновенным разрывом сессии.
- Командная строка `vpnhub` с теми же функциями.
- Проверка конфликтов подсетей и портов (например, если на сервере уже есть WireGuard).

## Требования

- VDS на **KVM** (на OpenVZ/LXC обычно нет модулей WireGuard/PPP), белый IPv4.
- **Ubuntu 22.04 / 24.04** или **Debian 11 / 12**, root.
- Открытые у хостера порты:

| Протокол | Порты |
|---|---|
| Веб-панель | 8443/tcp |
| OpenVPN | 1194/udp |
| WireGuard | 51820/udp |
| L2TP/IPsec | 500/udp, 4500/udp |
| PPTP | 1723/tcp + протокол GRE |

## Установка

```bash
git clone https://github.com/pptkaa-del/vpnhub.git
cd vpnhub
sudo ./install.sh
```

В конце будет выведено:

```
Веб-панель:   https://203.0.113.10:8443
Логин:        admin
Пароль:       Xr7...
L2TP PSK:     ...
```

Браузер предупредит о самоподписанном сертификате — подтвердите переход.

Параметры установки:

```bash
sudo ./install.sh --endpoint vpn.example.com      # домен вместо IP
sudo ./install.sh --no-pptp --no-l2tp             # только OpenVPN и WireGuard
sudo ./install.sh --wireguard-net 10.20.0.0/24    # если 10.9.0.0/24 занята
sudo ./install.sh --ovpn-proto tcp --ovpn-port 443
sudo ./install.sh --panel-port 9443
```

VPN-подсети по умолчанию:

| Протокол | Подсеть | Сервер |
|---|---|---|
| OpenVPN | 10.8.0.0/24 | 10.8.0.1 |
| WireGuard | 10.9.0.0/24 | 10.9.0.1 |
| L2TP/IPsec | 10.10.0.0/24 | 10.10.0.1 |
| PPTP | 10.11.0.0/24 | 10.11.0.1 |

> **Уже стоит WireGuard?** wg-easy и многие инструкции используют `10.8.0.0/24`.
> Установщик это обнаружит и остановится — задайте другую подсеть, например
> `--openvpn-net 10.18.0.0/24`. Порт WireGuard тоже придётся сменить: `--wg-port 51821`.

## Быстрый старт: доступ к устройству за Cudy LT300

1. Смените LAN-подсеть роутера на уникальную, например `192.168.60.1/24`
   (не `192.168.1.0/24` и не `192.168.0.0/24` — они совпадут с вашей домашней сетью).
2. В панели: **Добавить** → имя `cudy1`, протокол **WireGuard**, тип **Роутер**,
   LAN `192.168.60.0/24` → **Создать** → скачайте `cudy1.conf`.
3. На роутере: VPN → WireGuard client → загрузите конфиг (см. [docs/ROUTERS.md](docs/ROUTERS.md)).
4. В панели создайте клиента для себя, например `laptop` (WireGuard) →
   импортируйте конфиг или QR-код в приложение WireGuard.
5. `ping 192.168.60.x` — устройство за роутером отвечает.

## Командная строка

```bash
vpnhub list                                         # пользователи и online
vpnhub add cudy1 --proto wireguard --router 192.168.60.0/24
vpnhub add rut950 --proto openvpn --router 192.168.50.0/24
vpnhub add keenetic --proto l2tp --router 192.168.70.0/24
vpnhub add laptop --proto wireguard                 # клиент, раздельный туннель
vpnhub add phone --proto wireguard --full           # весь трафик через VPN
vpnhub add win --proto l2tp --password 'MyPass123'
vpnhub show laptop                                  # конфиг / логин и пароль
vpnhub export rut950                                # tar.gz с сертификатами
vpnhub del laptop                                   # отозвать доступ
vpnhub status                                       # состояние служб
vpnhub passwd                                       # новый пароль панели
vpnhub panel-public                                 # если закрыли панель «только из VPN»
```

## Как устроена маршрутизация

| Роутер подключён по | Как сервер узнаёт LAN |
|---|---|
| OpenVPN | `ccd/<имя>`: `iroute`, в `server.conf`: `route` |
| WireGuard | `AllowedIPs` пира + `ip route … dev wg0` |
| L2TP / PPTP | статический IP в `chap-secrets` + `/etc/ppp/ip-up.d/vpnhub` добавляет маршрут при подключении |

Клиенты получают маршруты ко всем LAN роутеров и всем VPN-подсетям:
OpenVPN — через `push route`, WireGuard — через `AllowedIPs` в конфиге.
Для L2TP/PPTP-клиентов (Windows, телефоны) маршруты не передаются: либо
включите «использовать шлюз удалённой сети», либо добавьте маршрут вручную
(`route add 192.168.60.0 mask 255.255.255.0 10.10.0.1`).

> После добавления **нового роутера** WireGuard-клиентам нужно заново скачать
> конфиг (в нём список подсетей), OpenVPN-клиентам — переподключиться.

## Файлы

| Путь | Что |
|---|---|
| `/etc/vpnhub/state.json` | все пользователи и настройки (источник истины) |
| `/opt/vpnhub` | код панели и CLI |
| `/etc/openvpn/server/`, `/etc/openvpn/easy-rsa/` | OpenVPN, PKI |
| `/etc/wireguard/wg0.conf` | WireGuard |
| `/etc/ipsec.conf`, `/etc/xl2tpd/`, `/etc/pptpd.conf`, `/etc/ppp/chap-secrets` | L2TP/IPsec, PPTP |
| `/etc/nginx/conf.d/vpnhub.conf`, `/etc/vpnhub/tls/` | HTTPS для панели |

Конфиги генерируются из `state.json` — не правьте их вручную, они будут перезаписаны.
**Резервная копия:** `tar czf vpnhub-backup.tgz /etc/vpnhub /etc/openvpn /etc/wireguard`.

## Обновление и удаление

```bash
cd vpnhub && git pull && sudo ./install.sh   # обновить, пользователи сохраняются
sudo ./uninstall.sh                          # удалить всё
```

## Безопасность

- **PPTP небезопасен** (MS-CHAPv2 взламывается). Используйте его только для
  старых устройств, которые не умеют ничего другого, или отключите: `--no-pptp`.
- L2TP/IPsec использует общий PSK — для новых устройств лучше WireGuard или OpenVPN.
- Панель защищена паролем, HTTPS, CSRF-токенами и блокировкой после 5 неудачных
  попыток. Для максимальной защиты включите в настройках «Панель доступна только из VPN».
- Панель работает от root (ей нужно управлять службами и firewall) — не открывайте
  её посторонним.

## Диагностика

```bash
vpnhub status
journalctl -u openvpn-server@server -u wg-quick@wg0 -u xl2tpd -u pptpd -u strongswan-starter -f
journalctl -u vpnhub-panel -f
wg show
iptables -S VPNHUB-IN; iptables -S VPNHUB-FWD
```

## Лицензия

MIT
