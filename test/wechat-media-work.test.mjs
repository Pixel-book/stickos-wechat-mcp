import assert from 'node:assert/strict';
import test from 'node:test';
import { MediaWork } from '../dist/wechat-media-work.js';

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return { promise, resolve };
}

test('overlapping attachment work survives cancellation of one reader and is discarded when done', async () => {
  const scope = new MediaWork().scope(['grant', 'conversation', 'message', 'receipt']);
  const finish = deferred();
  const started = deferred();
  const cancelled = new AbortController();
  let calls = 0;
  const decode = async signal => {
    calls++;
    started.resolve(signal);
    await finish.promise;
    return Buffer.from('synthetic attachment');
  };
  const first = scope(['parse', 'png'], cancelled.signal, decode);
  const firstRejected = assert.rejects(first, { name: 'AbortError' });
  const second = scope(['parse', 'png'], undefined, decode);
  const worker = await started.promise;
  cancelled.abort();
  await firstRejected;
  assert.equal(worker.aborted, false);
  assert.equal(calls, 1);
  finish.resolve();
  assert.deepEqual(await second, Buffer.from('synthetic attachment'));
  await scope(['parse', 'png'], undefined, decode);
  assert.equal(calls, 2);
});

test('isolated grants do separate work, and cancelling all readers permits a clean retry', async () => {
  const pool = new MediaWork();
  const first = pool.scope(['grant-one', 'receipt']);
  const second = pool.scope(['grant-two', 'receipt']);
  const started = deferred();
  const stopped = deferred();
  const a = new AbortController();
  const b = new AbortController();
  let launches = 0;
  const transfer = signal => new Promise((resolve, reject) => {
    launches++;
    started.resolve();
    signal.addEventListener('abort', () => {
      stopped.resolve();
      reject(signal.reason);
    }, { once: true });
  });
  const readers = [first(['read'], a.signal, transfer), first(['read'], b.signal, transfer)]
    .map(result => assert.rejects(result, { name: 'AbortError' }));
  await started.promise;
  assert.equal(await second(['read'], undefined, async () => 'other grant'), 'other grant');
  a.abort();
  b.abort();
  await Promise.all([...readers, stopped.promise]);
  assert.equal(launches, 1);
  await assert.rejects(first(['read'], a.signal, () => assert.fail('an already-aborted reader launched work')), { name: 'AbortError' });
  assert.equal(await first(['read'], undefined, async () => 'fresh read'), 'fresh read');
});
