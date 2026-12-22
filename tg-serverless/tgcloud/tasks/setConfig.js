import { kv } from 'sdk';
import { CONFIG_KEY } from '../lib/config.js';

export default async function (input) {
  if (!input || !input.vpsUrl || !input.vpsAuth || !input.ownerId) {
    throw new Error('Required fields: vpsUrl, vpsAuth, ownerId');
  }
  const next = {
    vpsUrl: String(input.vpsUrl).replace(/\/+$/, ''),
    vpsAuth: String(input.vpsAuth),
    ownerId: String(input.ownerId),
    chatId: String(input.chatId || input.ownerId),
    appUrl: input.appUrl ? String(input.appUrl) : '',
  };
  await kv.set(CONFIG_KEY, next);
  console.info('Saved app:config', {
    vpsUrl: next.vpsUrl,
    hasAuth: Boolean(next.vpsAuth),
    hasOwner: Boolean(next.ownerId),
    hasAppUrl: Boolean(next.appUrl),
  });
}
