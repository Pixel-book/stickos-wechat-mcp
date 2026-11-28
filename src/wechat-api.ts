import { readBearer } from './config.js';

type Query = Record<string, string | number | boolean | undefined>;
interface RequestOptions {
  query?: Query;
  body?: object;
  method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
  key?: string;
  accept?: string;
  signal?: AbortSignal;
  maximumJsonBytes?: number;
}

export class WxApiError extends Error {
  constructor(readonly status: number, readonly code?: string) {
    super('wx API returned an error');
  }
}

export function record(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

export function validAutoDownloadLimit(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0 && value <= 512 * 1024 * 1024;
}

export const nativeLoginProgressStates = ['awaiting_approval', 'expired', 'failed', 'cancelled', 'needs_login'] as const;
export type NativeLoginProgress = { state: typeof nativeLoginProgressStates[number]; observedAt: string };

export async function limitedBody(response: Response, maximum: number, exact = false): Promise<Buffer> {
  const length = Number(response.headers.get('content-length') ?? 0);
  if (length > maximum) {
    await response.body?.cancel();
    throw new WxApiError(413, 'response_too_large');
  }
  if (!response.body) {
    if (exact && maximum !== 0) throw new WxApiError(409, 'media_length_changed');
    return Buffer.alloc(0);
  }
  // An exact native cache receipt lets us fill one buffer as the body arrives.
  const exactBytes = exact ? Buffer.allocUnsafe(maximum) : undefined;
  const reader = response.body.getReader();
  let bytes = 0;
  const chunks: Uint8Array[] = [];
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) {
        if (exactBytes && bytes !== maximum) throw new WxApiError(409, 'media_length_changed');
        return exactBytes ?? Buffer.concat(chunks, bytes);
      }
      bytes += chunk.value.byteLength;
      if (bytes > maximum) throw new WxApiError(413, 'response_too_large');
      if (exactBytes) exactBytes.set(chunk.value, bytes - chunk.value.byteLength);
      else chunks.push(chunk.value);
    }
  } catch (error) {
    await reader.cancel().catch(() => undefined);
    throw error;
  } finally {
    reader.releaseLock();
  }
}

export class WxApi {
  private readonly token: string;
  private readonly base: URL;

  constructor(endpoint: string, account: string, tokenFile: string) {
    this.base = new URL(endpoint.replace(/\/$/, '') + '/accounts/' + encodeURIComponent(account));
    this.token = readBearer(tokenFile);
  }

  private async call(path: string, options: RequestOptions) {
    const url = new URL(this.base.href + path);
    if (url.origin !== this.base.origin || (url.pathname !== this.base.pathname
      && !url.pathname.startsWith(this.base.pathname + '/')) || url.search || url.hash) {
      throw new WxApiError(400, 'invalid_path');
    }
    for (const [name, value] of Object.entries(options.query ?? {})) {
      if (value !== undefined) url.searchParams.set(name, String(value));
    }
    const headers: Record<string, string> = { Authorization: 'Bearer ' + this.token, Accept: options.accept ?? 'application/json' };
    if (options.key) headers['Idempotency-Key'] = options.key;
    let body: BodyInit | undefined;
    if (options.body instanceof FormData) {
      body = options.body;
    } else if (options.body) {
      body = JSON.stringify(options.body);
      headers['Content-Type'] = 'application/json';
    }
    const timeout = AbortSignal.timeout(8000);
    const response = await fetch(url, {
      method: options.method ?? (options.body ? 'POST' : 'GET'),
      headers, body, redirect: 'error',
      signal: options.signal ? AbortSignal.any([options.signal, timeout]) : timeout,
    });
    if (!response.ok) {
      let code: string | undefined;
      try {
        const error = record(JSON.parse((await limitedBody(response, 4096)).toString('utf8'))).error;
        const value = typeof error === 'string' ? error : record(error).code;
        if (typeof value === 'string' && /^[a-z][a-z0-9_]{0,90}$/.test(value)) code = value;
      } catch { /* Only a bounded upstream error code is used. */ }
      throw new WxApiError(response.status, code);
    }
    return response;
  }

  async json(path: string, options: RequestOptions = {}): Promise<unknown> {
    const response = await this.call(path, options);
    return JSON.parse((await limitedBody(response, options.maximumJsonBytes ?? 8 * 1024 * 1024)).toString('utf8'));
  }

  async autoDownloadLimit(signal?: AbortSignal) {
    const timeout = AbortSignal.timeout(2500);
    const { autoDownloadMaxBytes } = record(await this.json('/settings', {
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    }));
    return validAutoDownloadLimit(autoDownloadMaxBytes) ? autoDownloadMaxBytes : null;
  }

  async loginProgress(now: () => number, signal: AbortSignal): Promise<NativeLoginProgress | undefined> {
    const limit = 24;
    const { items } = record(await this.json('/events', {
      query: { newest: true, limit }, maximumJsonBytes: 64 * 1024,
      signal: AbortSignal.any([signal, AbortSignal.timeout(1500)]),
    }));
    if (!Array.isArray(items) || items.length > limit) return;
    // The native API returns its newest retained events in ascending cursor order.
    for (const raw of items.reverse()) {
      const event = record(raw);
      const data = record(event.data);
      if (event.kind !== 'operation.updated' || data.kind !== 'login') continue;
      const state = nativeLoginProgressStates.find(value => value === data.state);
      if (!state || typeof event.createdAt !== 'string') return;
      const observed = Date.parse(event.createdAt);
      const age = now() - observed;
      // A phone challenge only remains actionable while the native login poll is updating it.
      const maxAge = state === 'awaiting_approval' ? 12_000 : 15 * 60_000;
      if (Number.isFinite(age) && age >= 0 && age < maxAge) return { state, observedAt: new Date(observed).toISOString() };
      return;
    }
  }

  async bytes(path: string, maximum: number, signal?: AbortSignal, query?: Query) {
    const response = await this.call(path, { accept: '*/*', signal, query });
    return { bytes: await limitedBody(response, maximum), type: response.headers.get('content-type') ?? '' };
  }

  async cachedBytes(path: string, expectedLength: number, signal: AbortSignal, query?: Query) {
    const response = await this.call(path, { accept: '*/*', signal, query });
    const length = response.headers.get('content-length');
    if (length !== null && Number(length) !== expectedLength) {
      await response.body?.cancel();
      throw new WxApiError(409, 'media_length_changed');
    }
    const bytes = await limitedBody(response, expectedLength, true);
    return { bytes, type: response.headers.get('content-type') ?? '', sourceSha256: response.headers.get('x-source-sha256') };
  }

  async upload(name: string, type: string, bytes: Uint8Array<ArrayBuffer>, signal?: AbortSignal) {
    const form = new FormData();
    form.set('file', new Blob([bytes], { type }), name);
    return this.json('/uploads', { body: form, signal });
  }
}
