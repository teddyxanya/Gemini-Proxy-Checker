# Переезд на новый RU VPS за 10 минут

Этот набор позволяет быстро перенести `Gemini-Proxy-Checker`, `e0f-sub.service` и каскадный `SPB Relay` (`xray.service`) на чистый Ubuntu/Debian VPS.

> **Важно:** никогда не коммитьте `.env`, `profiles.json` и рабочий `/usr/local/etc/xray/config.json` в Git!

## Шаг 1. Бэкап 3 секретных файлов со старого VPS (1 мин)
```bash
scp root@<OLD_VPS_IP>:/opt/gemini-proxy-checker/.env ./backup.env
scp root@<OLD_VPS_IP>:/opt/gemini-proxy-checker/profiles.json ./backup.profiles.json
scp root@<OLD_VPS_IP>:/usr/local/etc/xray/config.json ./backup.xray.json
```

*(Опционально: также сохраните `/root/xray/config.json`, если контейнер `xray` поднимается отдельно.)*

## Шаг 2. Запуск bootstrap на новом VPS (4 мин)
```bash
ssh root@<NEW_VPS_IP>
git clone https://github.com/teddyxanya/Gemini-Proxy-Checker.git /opt/gemini-proxy-checker
bash /opt/gemini-proxy-checker/deploy/bootstrap-vps.sh
```

## Шаг 3. Восстановление 3 файлов (2 мин)
```bash
scp ./backup.env root@<NEW_VPS_IP>:/opt/gemini-proxy-checker/.env
scp ./backup.profiles.json root@<NEW_VPS_IP>:/opt/gemini-proxy-checker/profiles.json
scp ./backup.xray.json root@<NEW_VPS_IP>:/usr/local/etc/xray/config.json
```

Проверьте в `.env` переменные:
- `DASHBOARD_USER` и `DASHBOARD_PASS` — HTTP Basic Auth для веб-дашборда `/dashboard`.
- `RELAY_PUBLIC_HOST` — внешний IP/хост нового VPS (для генерации ссылок импорта в дашборде).
- `ORIGIN_SUB_URL` — домен нового VPS (используется и для `VLESS + WS + TLS` на `/vless-ws`).

*(Если создаёте `config.json` с нуля из `deploy/xray-relay.config.template.json` — в нём уже описаны все 7 inbound'ов: `8443` Reality `dl.google.com`, `8444` Reality RU SNI `yandex.ru`, `8445` XHTTP+Reality `/xhttp-relay`, `127.0.0.1:8446` VLESS+WS `/vless-ws`, `8447` VLESS+gRPC+Reality `grpc-relay`, `127.0.0.1:8448` Trojan+WS `/trojan-ws`, `8388` Shadowsocks. Замените `<UUID>`, `<PRIVATE_KEY>`, `<SHORT_ID>`, `<TROJAN_PASSWORD>`, `<SS_PASSWORD>`. Для 8-го протокола `Hysteria2 (8449/udp)` используйте `deploy/hysteria2-relay.config.template.yaml` и `deploy/hysteria2-relay.service.template`.)*

## Шаг 4. Проверка и запуск сервисов (2 мин)
```bash
xray run -test -config /usr/local/etc/xray/config.json
systemctl enable --now xray.service e0f-sub.service
systemctl is-active xray.service e0f-sub.service
```

Добавьте задачи `cron` (`crontab -e`):
```cron
0 */3 * * * /opt/gemini-proxy-checker/run.sh >> /var/log/gemini-proxy-checker.log 2>&1
*/10 * * * * /opt/gemini-proxy-checker/quick_check.sh >> /var/log/gemini-quick-check.log 2>&1
```

## Шаг 5. Переключение DNS (1 мин)
1. В Cloudflare (или у DNS-провайдера) обновите A-запись `origin.<ваш-домен>` на `<NEW_VPS_IP>`.
2. Проверьте дашборд: `https://origin.<ваш-домен>/dashboard?token=<SUB_TOKEN>` и команду `/vpn` в Telegram-боте.
3. Удалите локальные файлы `backup.*` после проверки.
