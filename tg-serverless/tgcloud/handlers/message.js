import { api } from 'sdk';
import { getAppConfig, isOwner, callVps, buildPanelMarkup } from '../lib/config.js';

const ALLOWED_COMMANDS = new Set([
  '/start',
  '/help',
  '/vpn',
  '/status',
  '/profiles',
  '/list',
  '/newprofile',
  '/add',
  '/create',
  '/delprofile',
  '/delete',
  '/del',
  '/check',
  '/check_nodes',
  '/sync',
  '/rotate_protocols',
]);

export default async function (message) {
  if (!message || !message.chat || !message.text) return;

  const text = String(message.text).trim();
  if (!text.startsWith('/')) return;

  const parts = text.split(/\s+/);
  const rawCmd = parts[0].toLowerCase().split('@')[0];
  const args = parts.slice(1);
  const chatId = message.chat.id;
  const senderId = message.from?.id ? String(message.from.id) : '';

  const cfg = await getAppConfig();
  if (!cfg) {
    await api.sendMessage({
      chat_id: chatId,
      text: '⚠️ Бот ещё не сконфигурирован (app:config отсутствует в kv).',
    });
    return;
  }

  if (!isOwner(senderId, cfg)) {
    await api.sendMessage({
      chat_id: chatId,
      text: '⛔ Доступ ограничен владельцу бота.',
    });
    return;
  }

  if (!ALLOWED_COMMANDS.has(rawCmd)) {
    await api.sendMessage({
      chat_id: chatId,
      text: `Неизвестная команда: <code>${rawCmd}</code>\nИспользуйте /help или откройте панель.`,
      parse_mode: 'HTML',
      reply_markup: buildPanelMarkup(cfg),
    });
    return;
  }

  try {
    const res = await callVps(
      '/api/tg_command',
      {
        method: 'POST',
        body: JSON.stringify({
          cmd: rawCmd,
          args,
          sender_user_id: senderId,
          chat_id: String(chatId),
        }),
      },
      cfg
    );

    if (!res.ok) {
      await api.sendMessage({
        chat_id: chatId,
        text: `🔴 Ошибка ответа VPS (HTTP ${res.status}) при выполнении <code>${rawCmd}</code>.`,
        parse_mode: 'HTML',
        reply_markup: buildPanelMarkup(cfg),
      });
      return;
    }

    const data = await res.json();
    const replyText = data?.text || (data?.error ? `⚠️ ${data.error}` : 'Готово.');
    await api.sendMessage({
      chat_id: chatId,
      text: replyText,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
      reply_markup: buildPanelMarkup(cfg),
    });
  } catch (err) {
    await api.sendMessage({
      chat_id: chatId,
      text:
        `🔴 <b>VPS (${cfg.vpsUrl}) недоступен</b>\n` +
        `<code>${String(err?.message || err)}</code>\n\n` +
        `Бот работает на Telegram Serverless — сообщение доставлено напрямую из облака Telegram.`,
      parse_mode: 'HTML',
      reply_markup: buildPanelMarkup(cfg),
    });
  }
}
