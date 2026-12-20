# Changelog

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
