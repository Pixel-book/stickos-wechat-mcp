import { createHash } from 'node:crypto';
import { record } from './wechat-api.js';
import type { WxApi } from './wechat-api.js';
import type { WxVault } from './wechat-vault.js';

const nativeUploadId = /^upload_[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const retryDelays = [15_000, 60_000, 5 * 60_000, 30 * 60_000, 2 * 3600_000, 6 * 3600_000];

export function verifiedUpload(value: unknown, name: string, mime: string, bytes: Uint8Array) {
  const source = record(value);
  if (typeof source.id !== 'string' || !nativeUploadId.test(source.id)
    || source.name !== name || source.mediaType !== mime || source.byteLength !== bytes.length
    || source.sha256 !== createHash('sha256').update(bytes).digest('hex')) return;
  return source.id;
}

export class WxUploads {
  private readonly active = new Set<string>();
  private sweeping = false;

  constructor(private readonly api: WxApi, private readonly vault: WxVault, private readonly now: () => number,
    private readonly stop: AbortSignal) {}

  begin() {
    if (this.stop.aborted) return;
    const id = this.vault.beginUpload(this.now());
    if (id) this.active.add(id);
    return id;
  }

  record(id: string, sourceId: string) {
    this.stop.throwIfAborted();
    this.vault.recordUpload(id, sourceId);
  }

  async finish(id: string, sourceId: string | undefined) {
    try {
      if (this.stop.aborted) return;
      if (sourceId) await this.release(id, sourceId, 0);
      else this.vault.unconfirmedUpload(id, this.now());
    } catch { console.error('微信附件清理记录保存失败'); }
    finally { this.active.delete(id); }
  }

  async sweep() {
    if (this.sweeping || this.stop.aborted) return;
    this.sweeping = true;
    try {
      for (const { id, sourceId, tries } of this.vault.dueUploads(this.now())) {
        if (this.stop.aborted) break;
        if (this.active.has(id)) continue;
        if (sourceId) await this.release(id, sourceId, tries);
        else this.vault.unconfirmedUpload(id, this.now());
      }
    } catch { console.error('微信待清理附件检查失败'); }
    finally { this.sweeping = false; }
  }

  private async release(id: string, sourceId: string, tries: number) {
    let confirmed = false;
    if (nativeUploadId.test(sourceId)) {
      try {
        const signal = AbortSignal.any([this.stop, AbortSignal.timeout(2500)]);
        const result = record(await this.api.json('/uploads/' + encodeURIComponent(sourceId), { method: 'DELETE', signal }));
        confirmed = typeof result.released === 'boolean';
      } catch { /* A pending native send or an unavailable daemon can be retried. */ }
    }
    if (this.stop.aborted) return;
    if (confirmed) this.vault.finishUpload(id);
    else this.vault.deferUpload(id, this.now() + retryDelays[Math.min(tries, retryDelays.length - 1)]!);
  }
}
