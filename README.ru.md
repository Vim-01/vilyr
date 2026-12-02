# Vilyr — Edge Selective Router

Лёгкий управляющий демон на Rust (`vilyrd` + `vilyrctl`), DNS-управляемый селективный маршрутизатор и встроенный Web UI (~34 KiB gzip) для **OpenWrt (`22.03 – 25.12+`)**, **Keenetic / Netcraze (`KeeneticOS 4.x + Entware`)** и других Linux-маршрутизаторов.

## Архитектура и возможности

- **Единый статический бинарник (`vilyrd` / `vilyrctl`)**: Асинхронный Tokio-демон со встроенным UI (`rust-embed`, HTTP + SSE, cookie-сессии + CSRF, Argon2id, защита от перебора пароля). Не требует LuCI, Python или Node.js на роутере.
- **Два бэкенда фаервола (автоопределение)**:
  - **OpenWrt / современный Linux (`nftables`)**: Изолированная таблица `table inet vilyr` (не конфликтует с `fw4`). Автоматически проверяет `/proc/modules`, `/sys/module`, `modules.builtin` и `modules.dep` на наличие `nft_tproxy`, `nft_socket`, `nft_redir` и `nft_fib_inet` (автоматически опускает `fib daddr type`, если на минимальном образе нет `kmod-nft-fib`).
  - **Keenetic / Netcraze / legacy Linux (`iptables` + `ipset`)**: Управляет собственными цепочками `VILYR_*` (`VILYR_DIVERT` + `TPROXY` либо `REDIRECT` + UDP/QUIC guard) и наборами `ipset` (`hash:ip` с TTL и `hash:net` с разбиением `/0` на два `/1`). Интегрируется с NDM KeeneticOS через `/opt/etc/ndm/netfilter.d/100-vilyr.sh` (`vilyrctl reload-firewall` -> отложенный `SIGUSR1` без сброса выученных IP и без перезапуска Xray).
- **Быстрая маршрутизация без форков**: Двухстековый (`[::]:5353`) UDP/TCP DNS-прокси наполняет `proxy_v4`/`proxy_v6` напрямую через Linux `AF_NETLINK` (`NFT_MSG_NEWSETELEM`) в `nftables` или пакетный `ipset restore -exist` в `iptables`. При первом запуске автоматически определяет локальный `127.0.0.1:5053` (`https-dns-proxy`) через `/proc/net/udp{,6}` или выбирает `1.1.1.1:53`.
- **Два движка ядра**: `Xray-core` (VLESS, XHTTP, Reality, Hysteria2; лог `"access": "none"` + `"loglevel": "warning"` в кольцевой буфер ОЗУ без записи во флеш-память) и опциональный `xray-rust` (требует `Tproxy`).
- **Надёжность и телеметрия**: 30-секундный Dead-Man's-Switch с автооткатом и встроенным SOCKS5-тестом (`POST /api/v1/activation/probe`), экстренный байпас (`vilyrctl bypass on`) и окна телеметрии `Live / 1m / 5m / 15m / Avg / Peak` (CPU %, softirq %, RAM, RSS/FD Xray, conntrack, сокеты, WAN Mbps/pps, температура SoC).

## Поддерживаемые архитектуры

Готовые статические musl-сборки выпускаются для:

- `x86_64` (`vilyrd-linux-x86_64-musl`)
- `aarch64` (`vilyrd-linux-aarch64-musl` — Xiaomi AX3000T / Filogic, RPi4/5, ARM64-роутеры)
- `armv7` (`vilyrd-linux-armv7-musleabihf` — ARMv7-модели OpenWrt и Keenetic)

> **Примечание по MIPS/MIPSEL**: 32-битные архитектуры `mips` и `mipsel` не поддерживаются из-за ограничений криптобиблиотеки `ring`.

## Установка на OpenWrt (`22.03 – 25.12+`)

Поддерживаются оба пакетных менеджера — `apk` (24.10+ / 25.x) и `opkg` (22.03 / 23.05 / 24.10).

### Быстрая установка в одну команду

```sh
curl -fsSL https://github.com/Vim-01/vilyr/releases/latest/download/vilyr-openwrt-install.sh | sh
```

*(Если `curl` не установлен, используйте `uclient-fetch -O - ... | sh`.)*

### Ручная установка на OpenWrt (совместимо с BusyBox)

1. Установите пакеты (`apk add` или `opkg install`):
   - Обязательно: `nftables-json` *(или `nftables`)*, `kmod-nft-nat`, `kmod-nft-redir`, `ip-full`, `ca-bundle`, `xray-core`
   - Рекомендуется: `kmod-nft-fib` (защита локального и WAN-трафика самого роутера)
   - Обязательно для **полноценного UDP/QUIC (`Tproxy`)** даже при работе с `Xray-core`: `kmod-nft-tproxy`, `kmod-nft-socket` *(без них Vilyr автоматически переключится в `Redirect` для TCP + ICMP-отбойник для UDP/QUIC)*
2. Установите бинарник через `mv`/`cp` + `chmod` *(в стандартном BusyBox нет утилиты `install`)*:
   ```sh
   rm -f /usr/bin/vilyrd
   mv /tmp/vilyrd-linux-aarch64-musl /usr/bin/vilyrd
   chmod 0755 /usr/bin/vilyrd
   ln -sf /usr/bin/vilyrd /usr/bin/vilyrctl
   ```
3. Поместите [`deploy/openwrt/vilyrd.init`](deploy/openwrt/vilyrd.init) в `/etc/init.d/vilyrd`, выполните `chmod 0755 /etc/init.d/vilyrd`, затем `/etc/init.d/vilyrd enable && /etc/init.d/vilyrd start`.
4. Откройте `http://<ip-роутера>:18443` и создайте учётную запись администратора.

> **Интеграция с `dnsmasq` на OpenWrt**: Если нужно использовать существующий `https-dns-proxy` на `127.0.0.1:5053`, Vilyr при первом запуске автоматически определяет слушатель на порту `5053` и подставляет его в `upstream_dns` (иначе используется `1.1.1.1:53`). При необходимости перенаправление 53-го порта через `dnsmasq` настраивается в разделе **Engine / Движок**.

## Установка на Keenetic / Netcraze (`KeeneticOS 4.x + Entware`)

Требуется установленный **Entware (`/opt/bin/opkg`)** на USB-накопителе или встроенной памяти роутера. Для полноценного TPROXY UDP/QUIC включите компонент ОС Keenetic **«Модули ядра netfilter»** (иначе Vilyr безопасно работает в режиме `Redirect`).

### Быстрая установка на Entware

```sh
curl -fsSL https://github.com/Vim-01/vilyr/releases/latest/download/vilyr-keenetic-install.sh | sh
```

Скрипт установит и настроит:
- Пакеты Entware (`iptables`, `ipset`, `ip-full`, `ca-bundle`, `curl`, опционально `xray-core`)
- Бинарник `/opt/sbin/vilyrd` и симлинк `/opt/sbin/vilyrctl`
- Каталог конфигурации `/opt/etc/vilyr` (автоматически выбирается `vilyrd`/`vilyrctl` на Entware)
- Инит-скрипт `/opt/etc/init.d/S99vilyrd`
- Хук NDM [`deploy/keenetic/100-vilyr.sh`](deploy/keenetic/100-vilyr.sh) в `/opt/etc/ndm/netfilter.d/100-vilyr.sh`, отправляющий `vilyrctl reload-firewall` (`SIGUSR1`) при перестройке правил фаервола KeeneticOS.

## CLI и локальная сборка

```sh
vilyrctl status
vilyrctl bypass on|off
vilyrctl reload-firewall
vilyrctl trace youtube.com
vilyrctl diag
vilyrd --firewall-backend auto|nftables|iptables --state-dir /etc/vilyr
```

Сборка из исходников:

```sh
./scripts/build-release.sh host        # сборка под текущую машину -> dist/
./scripts/build-release.sh all         # статические musl-бинарники x86_64, aarch64, armv7
```
