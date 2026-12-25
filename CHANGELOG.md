# Changelog

## v2.14.3 — 2026-12-25
- **`/mihomo` и `/clash` теперь включают AWG по умолчанию (`awg=1`)**, при этом наши релеи по-прежнему исключены (`relays=0`). Отключить AWG при необходимости можно флагом `&awg=0`.

## v2.14.2 — 2026-12-25
- **Санитизация публичного репо и конфига роутера:**
  - Убраны захардкоженные личные домены и IP VPS из `mihomo_builder.py`, `checker.py` (теперь берётся из `RELAY_PUBLIC_HOST`/`VPS_IP`) и `CHANGELOG.md`.
  - В `router/mihomo/config.yaml` ссылка `sub-e0f` заменена на плейсхолдер `<MIHOMO_SUB_URL>`.

## v2.14.1 — 2026-12-25
- **Ссылки Mihomo в боте, веб-дашборде и Mini App:**
  - `get_sub_urls()` возвращает `mihomo` (`<ORIGIN_SUB_URL>/mihomo?token=...`).
  - В командах `/profiles` и `/newprofile` добавлена ссылка **Роутер (Mihomo, без релеев)**, убран устаревший текст про `Mieru`/`Naive`.
  - В `/api/dashboard-status`, веб-дашборд и Telegram Mini App добавлены кнопки копирования **`Sub`** и **`Mihomo`** для каждого профиля.

## v2.14.0 — 2026-12-25
- **Нативная Mihomo (Clash Meta) подписка (`/mihomo` и `/clash`):**
  - Добавлен `mihomo_builder.py` (без сторонних зависимостей, поддержка `vless`, `trojan`, `ss`, `hysteria2`, `trusttunnel` H2+H3, опционально `wireguard`/AWG).
  - Добавлен фильтр `include_relays` / `exclude_hosts`: по умолчанию для домашнего роутера SPB Relay и SPB Transit **исключены** (`relays=0`, `awg=0`, `tt_h3=1`). Для включения релеев доступен `?relays=1`.
  - Эндпоинты `/mihomo` и `/clash` добавлены в `e0f_sub_server.py` (с проверкой `sub_token` и `Cache-Control: no-store`) и в pass-through `cf-sub-worker/src/index.js`.

## v2.13.1 — 2026-12-23
- Исправлена ошибка синтаксиса JS (`SyntaxError` в кавычках `btns.push(...)`) в `build_dashboard_html()`, из-за которой веб-дашборд зависал на «Загрузка...».

## v2.13.0 — 2026-12-23
- **Стабильность и антифлап:**
  - `e0f_sub_server.py`: `HTTPServer` заменён на `ThreadingHTTPServer` (убраны блокировки и `BrokenPipeError`).
  - Локальный `vpn_watchdog_worker` больше не шлёт дублирующие TG-алерты при `ENABLE_SUB_TG_BOT=false` (остаётся автоперезапуск `xray.service` и лог).
  - Внешний `tgcloud/tasks/watchdog.js` требует 2 подряд провала (~10 мин) перед алертом и шлёт «Восстановлено» только после реального алерта.
- **Усиление безопасности Mini App и `<ORIGIN_SUB_URL>`:**
  - `/status` закрыт HTTP Basic Auth (больше не публичный).
  - В `e0f_sub_server.py` добавлена защита от брутфорса по IP (5 ошибок за 5 мин → бан 10 мин, `HTTP 429`) и security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`).
  - В Telegram Serverless добавлена проверка свежести `auth_date` (`assertOwnerInitData`), экранирование HTML (`esc()`) и `dist/robots.txt`.
- **Актуальные адреса `e0f.cx Smart DNS` с кнопками копирования:**
  - В `/api/dashboard-status` добавлен `smartdns.servers`, добавлен экшен `refresh_smartdns`.
  - В Mini App и веб-дашборд добавлена карточка **«e0f.cx Smart DNS»** (кнопки `DoH` / `IP` / `DoT` + «Обновить Smart DNS»).

## v2.12.1 — 2026-12-23
- Исправлен `UnboundLocalError: req_token` в `POST /api/tg_command` (`e0f_sub_server.py`).

## v2.12.0 — 2026-12-23
- **Миграция `@podpisici_bot` на Telegram Serverless (`tg-serverless/`):**
  - Обработчик всех команд (`tgcloud/handlers/message.js`) проксирует команды на VPS `POST /api/tg_command` с Basic Auth и ограничением по владельцу.
  - Внешний 5-минутный watchdog (`tgcloud/tasks/watchdog.js`, cron `*/5 * * * *`) проверяет `<ORIGIN_SUB_URL>/api/dashboard-status` прямо с серверов Telegram (30-мин антиспам-кулдаун + уведомление о восстановлении).
  - Встроенная **Telegram Mini App** панель (`dist/index.html` + `endpoints/getStatus.js`, `endpoints/runAction.js`) со статусами, кнопками действий и копированием всех 8 ссылок `SPB Relay`.
  - Конфиг и секреты хранятся только в `sdk/kv` (`app:config`), задаются через `tasks/setConfig.js` — 0 секретов в git.
- **Защита `POST /api/tg_command` в `e0f_sub_server.py`:** теперь требует HTTP Basic Auth для всех внешних/проксированных запросов (проверка `X-Forwarded-For`/`X-Real-IP`) и ставит `Cache-Control: no-cache, no-store, must-revalidate`.
- **`.gitignore`:** добавлены `.tgcloud/`, `tg-serverless/.tgcloud/`, `tg-serverless/node_modules/`.

## v2.11.2 — 2026-12-21
- Исправлен `NameError: name 'naive_ok' is not defined` в `do_sync()` после удаления опроса `Mieru`/`Naive` (`mieru_ok = False`, `naive_ok = False`).

## v2.11.1 — 2026-12-21
- **Уборка мёртвых протоколов (`Mieru`/`Naive`):** в `e0f_sub_server.py` убран опрос `mieru/config` и `naiveproxy/subscription` из `do_sync()`, а в `/dashboard`, `/api/dashboard-status` (`extra_protocols`) и `/vpn` теперь выводятся только актуальные `AWG | TT | Hy2`.
- **Фильтр `ss://` в `checker.py`:** plain Shadowsocks исключён из EU-выходов (`auto-1..5`), чтобы канал VPS → EU использовал только шифрованные `vless://`/`trojan://`.

## v2.11.0 — 2026-12-21
- **Удалены устаревшие проверки Gemini Web/API и группы `GEMINI`/`GEMINI2`:**
  - Из `shadowrocket.conf` удалены группы `GEMINI`, `GEMINI2` и ссылки на них из `PROXY`.
  - `checker.py` переписан в быстрый **EU Node Latency Checker** (не требует `GEMINI_API_KEY`, не трогает `shadowrocket.conf`, тестирует `generate_204` latency ms + `api.telegram.org`, сортирует по задержке, обновляет `/root/xray/config.json` топ-5 быстрыми EU-нодами, сохраняет `checker_state.json` с `nodes`, `web`, `latencies`, `updated_at`, поддерживает `QUICK_CHECK=1`).
  - Удалён неиспользуемый файл `check_web_stub.py`.
  - `run.sh` больше не делает автокоммит/пуш `shadowrocket.conf`; `quick_check.sh` читает `nodes` (с fallback на `web`); обновлены подписи `/status` в `e0f_sub_server.py`.

## v2.10.0 — 2026-12-21
- **Уникальные имена RU AWG узлов:** в `config_to_wireguard_node()` добавлены `#{server_id} :{port}` для `Russia SPB (AWG)`/`(WG)`, устраняя 4 одинаковых имени для 4 разных RU endpoint'ов.
- **8 протоколов SPB Relay:** `get_relay_protocol_links()` расширен до 8 протоколов — добавлены `8447` `VLESS + gRPC + Reality` (`grpc-relay`), `443` `Trojan + WS + TLS` (`/trojan-ws`), и `8449/udp` `Hysteria2` (чтение из `/etc/hysteria/config.yaml` с `obfs=salamander`). Для `8443` сохранён тег `🇷🇺 SPB Relay (VLESS)` для совместимости с группами `shadowrocket.conf`.
- **Автоинъекция в `/sub?token=...` без дублей:** `do_sync()` теперь автоматически добавляет все ссылки из `get_relay_protocol_links()` и пропускает старые статические `SPB_RELAY_SS_URI`/`SPB_RELAY_VLESS_URI`/`SPB_TRANSIT_URI` (0 дублей для `8388`/`8443`).
- **Мониторинг `hysteria2-relay.service`:** добавлен в `get_vpn_stack_status()`, `/api/dashboard-status` и карточку `SPB Relay` в `/dashboard`.
- **Обновлён `deploy/`:** `xray-relay.config.template.json` (все 7 inbound'ов), добавлены `hysteria2-relay.config.template.yaml` и `hysteria2-relay.service.template`, обновлены `bootstrap-vps.sh` и `MIGRATION.md`.

## v2.9.1 — 2026-12-21
- Исправлен парсинг вывода `xray x25519 -i` (Xray 26.x использует метку `Password (PublicKey)`) в `_derive_reality_public_key()`, чтобы параметр `pbk=` корректно заполнялся во всех Reality-ссылках (`8443`, `8444`, `8445`).

## v2.9.0 — 2026-12-21
- **HTTP Basic Auth для дашборда (`/dashboard`, `/api/dashboard-status`, `/api/action`):** добавлен `check_dashboard_auth()` (`DASHBOARD_USER`/`DASHBOARD_PASS` из `.env`, сравнение через `hmac.compare_digest`, `401 Unauthorized` + `WWW-Authenticate: Basic realm="VPN Dashboard"`). Фронтенд дашборда больше не передаёт `?token=` в `fetch()`. Сохранён опциональный fallback по `?token=` из `profiles.json`.
- **Автопрогрев Smart DNS кэша:** `fetch_e0f_smartdns_servers()` безопасно вызывается при старте `run_server()` и внутри `get_vpn_stack_status()` при пустом кэше — дашборд сразу показывает все 3 узла (`Russia`, `Germany`, `USA`).
- **Динамические ссылки SPB Relay в дашборде:** добавлен `get_relay_protocol_links()` (читает `/usr/local/etc/xray/config.json`, автоматически вычисляет Reality `pbk` через `xray x25519 -i` с кэшированием в памяти) и карточка **«Протоколы SPB Relay»** с кнопками **«Копировать»** для всех 5 протоколов (`8443` Reality, `8444` Reality RU SNI, `8445` XHTTP+Reality, `8446` WS+TLS, `8388` Shadowsocks).
- **Шаблон и документация:** `deploy/xray-relay.config.template.json` обновлён до всех 5 inbound'ов (без секретов); `DASHBOARD_USER`, `DASHBOARD_PASS`, `RELAY_PUBLIC_HOST` добавлены в `.env.example`, `deploy/MIGRATION.md` и `README.md`.

## v2.8.0 — 2026-12-21
- **Единый веб-дашборд (`/dashboard`):** добавлены token-gated эндпоинты `GET /dashboard`, `GET /api/dashboard-status` и `POST /api/action` (dark responsive UI без внешних CDN — работает под ТСПУ; карточки `SPB Relay`, `EU Cascade Exit`, `e0f.cx Smart DNS`, `Profiles`, `Доп. протоколы` + кнопки `Перепроверить EU-ноды`, `Заменить все доп. протоколы`, `Перезапустить SPB Relay`, `Перезапустить Docker Xray`; токены в DOM не рендерятся).
- **Безопасная ротация протоколов (`rotate_all_extra_protocols`):** защищена `threading.Lock`, проверяет ответ `wireguard/configs?scope=portal` перед удалением/пересозданием AWG, обновляет доп. протоколы и Smart DNS кэш, шлёт отчёт в Telegram.
- **Telegram-бот:** добавлены команды `/vpn` (живой статус каскада), `/rotate_protocols` (только владелец) и `/check_nodes` (только владелец); обновлены `/start` и `/help`.
- **Фоновый watchdog (`vpn_watchdog_worker`):** каждые 5 минут проверяет `xray.service` и EU-выход через `127.0.0.1:1080`, один раз перезапускает упавший `xray.service`, отправляет Telegram-алерты с cooldown 30 минут и уведомление о восстановлении.
- **`shadowrocket.conf`:** `🇷🇺 SPB Relay (VLESS)` добавлен в `PROXY` как fallback после `AUTO-SPEED,AUTO-STABILITY` (`AUTO-SPEED` оставлен только для зарубежных узлов).
- **Набор миграции VPS за 10 минут (`deploy/`):** добавлены `xray-relay.config.template.json`, `e0f-sub.service.template`, `bootstrap-vps.sh` и русская инструкция `MIGRATION.md`.

## v2.7.0 — 2026-12-21
- **Устойчивый к РКН/ТСПУ DNS в `shadowrocket.conf`:** основной `dns-server` переключён на `https://common.dot.dns.yandex.net/dns-query, 77.88.8.8` (вместо напрямую блокируемых `dns.google`/`1.1.1.1`/`8.8.8.8`), `fallback-dns-server` — на `https://dns.google/dns-query#proxy, https://cloudflare-dns.com/dns-query#proxy, system`, включён `dns-direct-fallback-proxy = true` (`dns-direct-system = false` сохранён для корректного `GEOIP,RU,DIRECT`).
- **Bootstrap в `[Host]`:** добавлены статические записи `common.dot.dns.yandex.net = 77.88.8.8`, `dns.google = 8.8.8.8`, `cloudflare-dns.com = 1.1.1.1` для исключения DNS deadlock.
- В `README.md` добавлена рекомендация использовать узел `Russia` DoH из `e0f.cx` в `smartdns.sgmodule` в условиях ТСПУ (и упомянут вариант с self-hosted DoH).

## v2.6.1 — 2026-12-20
- **Устранены утечки shared CDN / аналитики / широких Google-доменов:** из `scripts/build_smartdns_hosts.py` исключены `challenges.cloudflare.com`, `static.cloudflareinsights.com`, `intercom.io`, `intercomcdn.com`, `segment.io`, `browser-intake-datadoghq.com`, `http-intake.logs.us5.datadoghq.com`, `self.events.data.microsoft.com`, `location.microsoft.com`, `firebaseinstallations.googleapis.com`, `trustedanalytics.com`, `trustedanalytics.net`, `snap-telemetry.io`, `suggestqueries.google.com`, `apis.google.com`, `clients6.google.com`, `lookerstudio.google.com` (AI-специфичные `gateway.ai.cloudflare.com` и `openai.com.cdn.cloudflare.net` сохранены).
- **Дополнены недостающие точные домены `e0f.cx`:** добавлены `fonts.googleapis.com`, `fonts.gstatic.com`, `ogs.google.com`, `psn.net`. Намеренно не добавлялись `www.gstatic.com` (используется `generate_204`) и `lh3–lh5.googleusercontent.com` (общие с Photos/Drive/Gmail).
- Перегенерированы `doheof.conf.template`, `smartdns_direct.list` и `smartdns.sgmodule`; обновлены два устаревших комментария в `shadowrocket.conf`.

## v2.6.0 — 2026-12-20
- **Переключаемый модуль Shadowrocket (`smartdns.sgmodule`):** добавлена генерация `.sgmodule` с полем `#!arguments=SmartDNS:...` (`{{{SmartDNS}}}` в `[Host]` и `DOMAIN-SET,...,smartdns_direct.list,DIRECT` в `[Rule]`), чтобы можно было менять Smart DNS URL/IP в одном поле и включать/выключать Smart DNS одним тумблером.
- **Чистый `shadowrocket.conf`:** удалены `include = doheof.conf` и правило `DOMAIN-SET,...,smartdns_direct.list,DIRECT` — базовый конфиг больше не содержит Smart DNS / Google AI `DIRECT`-правил и не может случайно подхватить старый глобальный `doheof.conf`.
- **Обратная совместимость VPS (`/smartdns-conf`):** `e0f_sub_server.py` теперь автоматически инжектирует `DOMAIN-SET,...,smartdns_direct.list,DIRECT` перед `FINAL,PROXY` при отдаче объединённого конфига.
- **GitHub Action:** обновлён для автоматического пересчёта всех 3 артефактов (`doheof.conf.template`, `smartdns_direct.list`, `smartdns.sgmodule`).

## v2.5.0 — 2026-12-20
- **Единый источник правды (`smartdns_direct.list`):** `scripts/build_smartdns_hosts.py` и GitHub Action теперь генерируют одновременно `doheof.conf.template` (`[Host]`) и `smartdns_direct.list` (формат `DOMAIN-SET` для `[Rule]`).
- **Синхронизация `[Rule]` в `shadowrocket.conf`:** удалены дублирующиеся и конфликтующие ручные правила (Google AI/Gemini, Steam/Epic/Riot/Origin/EA, Twitch `DIRECT`, и конфликтующий GitHub `PROXY`), заменены на одну строку `DOMAIN-SET,...,smartdns_direct.list,DIRECT`. `twitch-ads -> PROXY` оставлен выше.
- **Один приватный URL для Shadowrocket:** в `e0f_sub_server.py` добавлены token-gated эндпоинты `/smartdns-conf?token=<TOKEN>&region=Russia&proto=doh` (готовый объединённый `shadowrocket.conf` без ручного `doheof.conf`) и `/doheof.conf?token=<TOKEN>` (только `[Host]`) с кэшированием ответа `e0f.cx/api/smart-dns/config` на 1 час в памяти и `Cache-Control: no-store`.
- **Cloudflare Worker (`cf-sub-worker`):** добавлен pass-through без KV-кэширования для `/smartdns-conf` и `/doheof.conf`.

## v2.4.0 — 2026-12-20
- Переведён `shadowrocket.conf` на чистый DNS по умолчанию (`dns-server = https://dns.google/dns-query, https://1.1.1.1/dns-query, 8.8.8.8, 1.1.1.1`) вместо глобального перехвата всех доменов через `doheof.conf`.
- Сохранён `include = doheof.conf`, но теперь локальный файл должен содержать только секцию `[Host]` для доменов сервисов `e0f.cx` Smart DNS (без `[General] dns-server`).
- Добавлен генератор `scripts/build_smartdns_hosts.py` (Python stdlib), собирающий и компактифицирующий домены из поддерживаемых GitHub-списков (`v2fly/domain-list-community`, `itdoginfo/allow-domains`, `hydraponique/roscomvpn-geosite`, `blackmatrix7/ios_rule_script` + seed-список для недостающих сервисов `e0f.cx`).
- Добавлен шаблон без секретов `doheof.conf.template` с плейсхолдером `<SMART_DNS_SERVER>` и еженедельный GitHub Action `.github/workflows/update-smartdns-template.yml`.
- В `shadowrocket.conf` сужена секция 4 (`[Rule]`): убраны слишком широкие правила `DOMAIN-KEYWORD,google,DIRECT` и `DOMAIN-SUFFIX,googleapis.com,DIRECT`, добавлены точечные правила и `DOMAIN-SET` для Google AI / Gemini (`google_ai.lst`, `google-deepmind`).
- Добавлен `doheof.conf` в `.gitignore`, чтобы персональный Smart DNS URL никогда не попал в репозиторий; добавлен файл `VERSION` и инструкция в `README.md`.
