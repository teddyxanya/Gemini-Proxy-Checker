import { EndpointError } from 'sdk';
import { getAppConfig, isOwner, callVps } from '../lib/config.js';

const ALLOWED_ACTIONS = new Set([
  'check_nodes',
  'rotate_protocols',
  'restart_relay',
  'restart_xray',
]);

export default async function (input, ctx) {
  const cfg = await getAppConfig();
  const userId = ctx?.initData?.user?.id;
  if (!isOwner(userId, cfg)) {
    throw new EndpointError('Forbidden', { code: 'FORBIDDEN' });
  }

  const action = String(input?.action || '');
  if (!ALLOWED_ACTIONS.has(action)) {
    throw new EndpointError(`Unknown action: ${action}`, { code: 'INVALID_ACTION' });
  }

  try {
    const res = await callVps(
      '/api/action',
      {
        method: 'POST',
        body: JSON.stringify({ action }),
      },
      cfg
    );
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new EndpointError(data?.message || data?.error || `HTTP ${res.status}`, {
        code: 'ACTION_FAILED',
      });
    }
    return data;
  } catch (err) {
    if (err instanceof EndpointError) throw err;
    throw new EndpointError(`Action failed: ${err?.message || String(err)}`, {
      code: 'VPS_UNREACHABLE',
    });
  }
}
