import { EndpointError } from 'sdk';
import { getAppConfig, isOwner, callVps } from '../lib/config.js';

export default async function (_input, ctx) {
  const cfg = await getAppConfig();
  const userId = ctx?.initData?.user?.id;
  if (!isOwner(userId, cfg)) {
    throw new EndpointError('Forbidden', { code: 'FORBIDDEN' });
  }

  try {
    const res = await callVps('/api/dashboard-status', { method: 'GET' }, cfg);
    if (!res.ok) {
      throw new EndpointError(`VPS returned HTTP ${res.status}`, { code: 'VPS_HTTP_ERROR' });
    }
    return await res.json();
  } catch (err) {
    if (err instanceof EndpointError) throw err;
    throw new EndpointError(`VPS unreachable: ${err?.message || String(err)}`, {
      code: 'VPS_UNREACHABLE',
    });
  }
}
