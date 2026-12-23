import { kv, fetch, EndpointError } from 'sdk';

export const CONFIG_KEY = 'app:config';
export const WATCHDOG_KEY = 'watchdog:state';
const INIT_DATA_MAX_AGE_SEC = 86400; // 24h

export async function getAppConfig() {
  return await kv.get(CONFIG_KEY);
}

export function isOwner(userId, cfg) {
  if (!cfg || !cfg.ownerId) return false;
  return String(userId) === String(cfg.ownerId);
}

export function assertOwnerInitData(ctx, cfg) {
  const initData = ctx?.initData;
  const userId = initData?.user?.id;
  if (!isOwner(userId, cfg)) {
    throw new EndpointError('Forbidden', { code: 'FORBIDDEN' });
  }
  const authDate = Number(initData?.auth_date || 0);
  if (authDate > 0) {
    const nowSec = Math.floor(Date.now() / 1000);
    if (nowSec - authDate > INIT_DATA_MAX_AGE_SEC) {
      throw new EndpointError('Session expired, reopen Mini App', { code: 'SESSION_EXPIRED' });
    }
  }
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
