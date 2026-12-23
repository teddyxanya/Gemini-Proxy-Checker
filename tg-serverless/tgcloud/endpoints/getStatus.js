import { EndpointError } from 'sdk';
import { getAppConfig, assertOwnerInitData, callVps } from '../lib/config.js';

export default async function (input, ctx) {
  const cfg = await getAppConfig();
  assertOwnerInitData(ctx, cfg);

  const force = input && (input.force === true || input.force === 1);
  const path = force ? '/api/dashboard-status?force=1' : '/api/dashboard-status';

  try {
    const res = await callVps(path, { method: 'GET' }, cfg);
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
