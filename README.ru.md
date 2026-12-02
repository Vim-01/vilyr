# Vilyr

Лёгкий демон выборочного проксирования и DNS-маршрутизации для OpenWrt-роутеров с 256 МиБ ОЗУ и Linux-хостов.

[English](README.md) | **Русский**

[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/Vim-01/vilyr)](https://github.com/Vim-01/vilyr/releases)
[![CI](https://github.com/Vim-01/vilyr/actions/workflows/ci.yml/badge.svg)](https://github.com/Vim-01/vilyr/actions/workflows/ci.yml)

## Возможности

- **Двухъядерный супервизор (`vilyr-core`)**: управляет `Xray-core` (Go, лимиты `GOMEMLIMIT=40MiB`, `GOGC=50`, `GODEBUG=madvdontneed=1`, `GOMAXPROCS=2`) и `xray-rust` (`XRAY_TUN_PROFILE=low-memory`) с dry-run проверкой и автооткатом через 30 с.
- **Транспорты и OOM-ограничители**: встроенная поддержка `XHTTP` (`auto`, `stream-one`, `packet-up`, `stream-up`, `xmux`, `xPaddingObfsMode`, вложенный `downloadSettings`), `VLESS + REALITY` и `Hysteria2` (`ALPN h3`, `finalmask` Salamander/brutal, `pinnedPeerCertSha256`) с защитой памяти под 256 МиБ.
- **Маршрутизация без `.dat` (`vilyr-routing`)**: `DomainTrie` + объединённый IPv4/IPv6 `CidrSet` и двухстековый RFC 1035 DNS-форвардер (`[::]:5353`), который обновляет изолированную таблицу `table inet vilyr` (`nftables`, автоопределение `Redirect` / `Tproxy`) до выдачи ответа клиенту.
- **Веб-интерфейс Material You в одном бинарнике (`vilyr-web`, `frontend/`)**: Preact + TypeScript SPA (`< 80 KiB` gzip), вшитая в `vilyrd` (`--features embed-ui`), с аутентификацией Argon2id (`16 MiB` single-flight) + CSRF, RU/EN локализацией, динамической OKLCH-палитрой и SSE-телеметрией.

## Требования

- Linux или OpenWrt 25.12+ с `nftables` (`nft` CLI).
- Установленный бинарник ядра: `xray` (`Xray-core`) или `xray-rust`.
- **Режим ядра**: `xray-rust` требует `Tproxy` (`kmod-nft-tproxy` и `kmod-nft-socket` на OpenWrt); на ядрах только с `Redirect` работает `Xray-core` (`vilyr` блокирует переключение на `xray-rust` без `Tproxy`).

## Установка (OpenWrt `aarch64`)

```sh
# Скопируйте статический бинарник из Releases и создайте симлинк CLI
install -m 0755 vilyrd-linux-aarch64-musl /usr/bin/vilyrd
ln -sf /usr/bin/vilyrd /usr/bin/vilyrctl

# Установите и запустите procd-сервис
install -m 0755 vilyrd.init /etc/init.d/vilyrd
/etc/init.d/vilyrd enable
/etc/init.d/vilyrd start
```

Откройте `http://<ip-роутера>:18443` из локальной сети (первичная настройка разрешена только с RFC1918/localhost интерфейсов).

## CLI

| Команда | Назначение |
|---|---|
| `vilyrd [--state-dir DIR] [--listen HOST:PORT] [--dry-run-nft] [--no-dns]` | Запуск демона, DNS-форвардера, супервизора и веб-панели |
| `vilyrd --version` / `vilyrd -V` | Вывод версии бинарника |
| `vilyrctl status [--state-dir DIR]` | Текущий статус ядра и маршрутизации |
| `vilyrctl bypass <on\|off> [--state-dir DIR]` | Включение/отключение обхода по SSH |
| `vilyrctl trace <domain-or-ip> [--mac MAC] [--state-dir DIR]` | Трассировка решения для домена, IP или MAC-адреса |
| `vilyrctl diag [--state-dir DIR]` | Вывод обезличенного JSON диагностики |
| `vilyrctl parse <uri>` | Парсинг и проверка `vless://` или `hy2://` URI |

## Сборка из исходников

```bash
# Сборка единого бинарника (фронтенд + embed-ui)
./scripts/build-release.sh host
./scripts/build-release.sh aarch64-musl

# Проверки и тесты
cd frontend && pnpm exec tsc --noEmit && pnpm run build
cd ../backend
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --features vilyr-web/embed-ui -- -D warnings
cargo test --workspace --locked --features vilyr-web/embed-ui
```

## Безопасность и отказоустойчивость

- Каталог состояния (`/etc/vilyr`) создаётся с правами `0700`; `config.json`, `auth.json`, `core.json` и снапшоты записываются атомарно с правами `0600`.
- Секреты (`node.secret`, `tls.short_id`, `hy2_obfs_password`, `download_settings.short_id`, URL подписок) маскируются в логах, диагностике, экспорте и ответах API (`__UNCHANGED__`).
- При crash-loop `SafeMode` очищает правила `table inet vilyr` (fail-open), а изменения ядра и маршрутизации откатываются через 30 с без подтверждения (Dead-Man's Switch).

## Лицензия

GNU AGPL-3.0-only — см. [LICENSE](LICENSE).
