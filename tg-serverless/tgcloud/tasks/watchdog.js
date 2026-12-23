import { api, kv } from 'sdk';
import { getAppConfig, callVps, WATCHDOG_KEY, buildPanelMarkup } from '../lib/config.js';

const COOLDOWN_SEC = 1800; // 30 minutes anti-spam
const FAIL_THRESHOLD = 2; // require 2 consecutive failed ticks (~10 min)

function evaluateStatus(statusCode, data) {
  if (statusCode !== 200 || !data || typeof data !== 'object') {
    return { ok: false, reason: `HTTP ${statusCode} от /api/dashboard-status` };
  }
  const issues = [];
  if (!data.relay?.ok) issues.push(`SPB Relay: ${data.relay?.status || 'down'}`);
  if (!data.hysteria2_relay?.ok) issues.push(`Hy2 Relay: ${data.hysteria2_relay?.status || 'down'}`);
  if (!data.docker_xray?.ok) issues.push(`Docker Xray: ${data.docker_xray?.status || 'down'}`);
  if (!data.eu_exit?.ok) {
    issues.push('EU Exit недоступен');
  } else if (data.eu_exit.country === 'RU') {
    issues.push('EU Exit вернул RU (утечка прямого выхода)');
  }
  if (!data.probes?.telegram?.ok) {
    issues.push('VPS -> api.telegram.org недоступен');
  }
  if (issues.length > 0) {
    return { ok: false, reason: issues.join('; ') };
  }
  return { ok: true, reason: '' };
}

export default async function () {
  const cfg = await getAppConfig();
  if (!cfg || !cfg.vpsUrl || !cfg.vpsAuth || !cfg.chatId) {
    console.warn('External watchdog skipped: app:config missing');
    return;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const prev = (await kv.get(WATCHDOG_KEY)) || {
    ok: true,
    failStreak: 0,
    alerted: false,
    lastAlertAt: 0,
    reason: '',
  };

  let check;
  try {
    const res = await callVps('/api/dashboard-status', { method: 'GET' }, cfg);
    const data = res.ok ? await res.json() : null;
    check = evaluateStatus(res.status, data);
  } catch (err) {
    check = { ok: false, reason: `VPS недоступен снаружи: ${err?.message || String(err)}` };
  }

  const markup = buildPanelMarkup(cfg);

  if (!check.ok) {
    const failStreak = (Number(prev.failStreak) || 0) + 1;
    const cooldownPassed = nowSec - (Number(prev.lastAlertAt) || 0) >= COOLDOWN_SEC;
    if (failStreak >= FAIL_THRESHOLD && (!prev.alerted || cooldownPassed)) {
      await api.sendMessage({
        chat_id: cfg.chatId,
        text:
          `🚨 <b>[External Watchdog] Сбой VPN / VPS</b>\n` +
          `Подряд проверок с ошибкой: <b>${failStreak}</b>\n` +
          `Причина: <code>${check.reason}</code>\n` +
          `Проверка выполнена с серверов Telegram.`,
        parse_mode: 'HTML',
        reply_markup: markup,
      });
      await kv.set(WATCHDOG_KEY, {
        ok: false,
        failStreak,
        alerted: true,
        lastAlertAt: nowSec,
        reason: check.reason,
      });
    } else {
      await kv.set(WATCHDOG_KEY, {
        ok: false,
        failStreak,
        alerted: Boolean(prev.alerted),
        lastAlertAt: Number(prev.lastAlertAt) || 0,
        reason: check.reason,
      });
    }
    return;
  }

  if (prev.alerted) {
    await api.sendMessage({
      chat_id: cfg.chatId,
      text:
        `✅ <b>[External Watchdog] Восстановлено</b>\n` +
        `VPS и VPN-каскад снова работают штатно.`,
      parse_mode: 'HTML',
      reply_markup: markup,
    });
  }

  await kv.set(WATCHDOG_KEY, {
    ok: true,
    failStreak: 0,
    alerted: false,
    lastAlertAt: Number(prev.lastAlertAt) || 0,
    reason: '',
  });
}
