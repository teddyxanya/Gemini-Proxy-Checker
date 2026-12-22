import { kv, fetch } from 'sdk';

export const CONFIG_KEY = 'app:config';
export const WATCHDOG_KEY = 'watchdog:state';

export async function getAppConfig() {
  return await kv.get(CONFIG_KEY);
}

export function isOwner(userId, cfg) {
  if (!cfg || !cfg.ownerId) return false;
  return String(userId) === String(cfg.ownerId);
}

export async function callVps(path, options = {}, cfg = null) {
  const config = cfg || (await getAppConfig());
  if (!config || !config.vpsUrl || !config.vpsAuth) {
    throw new Error('Serverless config not initialized in kv (app:config)');
  }
  const baseUrl = String(config.vpsUrl).replace(/\/+$/, '');
  const url = `${baseUrl}${path}`;
  const headers = {
    Authorization: config.vpsAuth,
    ...(options.headers || {}),
  };
  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }
  return await fetch(url, {
    ...options,
    headers,
  });
}

export function buildPanelMarkup(cfg) {
  if (!cfg || !cfg.appUrl) return undefined;
  return {
    inline_keyboard: [
      [
        {
          text: '📱 VPN Панель',
          web_app: { url: cfg.appUrl },
        },
      ],
    ],
  };
}
