# Changelog

## v2.4.0 — 2026-12-20
- Переведён `shadowrocket.conf` на чистый DNS по умолчанию (`dns-server = https://dns.google/dns-query, https://1.1.1.1/dns-query, 8.8.8.8, 1.1.1.1`) вместо глобального перехвата всех доменов через `doheof.conf`.
- Сохранён `include = doheof.conf`, но теперь локальный файл должен содержать только секцию `[Host]` для доменов сервисов `e0f.cx` Smart DNS (без `[General] dns-server`).
- Добавлен генератор `scripts/build_smartdns_hosts.py` (Python stdlib), собирающий и компактифицирующий домены из поддерживаемых GitHub-списков (`v2fly/domain-list-community`, `itdoginfo/allow-domains`, `hydraponique/roscomvpn-geosite`, `blackmatrix7/ios_rule_script` + seed-список для недостающих сервисов `e0f.cx`).
- Добавлен шаблон без секретов `doheof.conf.template` с плейсхолдером `<SMART_DNS_SERVER>` и еженедельный GitHub Action `.github/workflows/update-smartdns-template.yml`.
- В `shadowrocket.conf` сужена секция 4 (`[Rule]`): убраны слишком широкие правила `DOMAIN-KEYWORD,google,DIRECT` и `DOMAIN-SUFFIX,googleapis.com,DIRECT`, добавлены точечные правила и `DOMAIN-SET` для Google AI / Gemini (`google_ai.lst`, `google-deepmind`).
- Добавлен `doheof.conf` в `.gitignore`, чтобы персональный Smart DNS URL никогда не попал в репозиторий; добавлен файл `VERSION` и инструкция в `README.md`.
