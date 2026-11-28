import { readHubConfig } from '../dist/config.js';
import { record, validAutoDownloadLimit, WxApi } from '../dist/wechat-api.js';

class PolicyError extends Error {}

try {
  const [action = 'show', previous, ...extra] = process.argv.slice(2);
  const stored = previous && /^[1-9]\d{0,8}$/.test(previous) ? Number(previous) : null;
  const validAction = action === 'show' ? previous === undefined
    : ['restrict', 'restore'].includes(action) && validAutoDownloadLimit(stored);
  if (!validAction || extra.length) throw new PolicyError('Usage: wechat-auto-download.mjs [show | restrict PREVIOUS_BYTES | restore PREVIOUS_BYTES]');

  const config = readHubConfig().wechat;
  if (!config) throw new PolicyError('WeChat configuration is unavailable');
  const api = new WxApi(config.endpoint, config.accountId, config.tokenFile);
  async function onlineIdentity() {
    const status = record(await api.json(''));
    if (status.id !== config.accountId || status.authenticated !== true || status.connection !== 'online'
      || typeof status.ownUsername !== 'string' || !status.ownUsername) throw new PolicyError('Native WeChat is not verified online');
    return status.ownUsername;
  }
  const identity = await onlineIdentity();
  const before = await api.autoDownloadLimit();
  if (before === null) throw new PolicyError('Native download setting is unavailable');
  const target = action === 'restrict' ? 0 : action === 'restore' ? stored : before;
  if (before !== target) {
    const expected = action === 'restrict' ? stored : 0;
    if (before !== expected) throw new PolicyError('Native download setting differs from the expected value');
    if (identity !== await onlineIdentity()) throw new PolicyError('Native WeChat account changed');
    const updated = record(await api.json('/settings', { method: 'PATCH', body: { autoDownloadMaxBytes: target } }));
    if (updated.autoDownloadMaxBytes !== target) throw new PolicyError('Native download setting was not acknowledged');
  }
  const after = await api.autoDownloadLimit();
  if (after !== target || identity !== await onlineIdentity()) throw new PolicyError('Native setting or account failed verification');
  console.log(JSON.stringify({ action, previousBytes: before, currentBytes: after, nativeOnline: true }));
} catch (error) {
  console.error(error instanceof PolicyError ? error.message : 'Native download setting could not be verified');
  process.exitCode = 1;
}
