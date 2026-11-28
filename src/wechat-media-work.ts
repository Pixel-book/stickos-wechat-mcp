export type MediaWorkScope = <T>(operation: readonly unknown[], signal: AbortSignal | undefined,
  run: (signal: AbortSignal) => Promise<T>) => Promise<T>;

interface PendingMediaWork<T> {
  result: Promise<T>;
  controller: AbortController;
  readers: number;
}

export class MediaWork {
  private readonly pending = new Map<string, PendingMediaWork<unknown>>();

  scope(binding: readonly unknown[]): MediaWorkScope {
    return (operation, signal, run) => this.join(JSON.stringify([binding, operation]), signal, run);
  }

  private async join<T>(key: string, signal: AbortSignal | undefined, run: (signal: AbortSignal) => Promise<T>) {
    signal?.throwIfAborted();
    let work = this.pending.get(key) as PendingMediaWork<T> | undefined;
    if (!work) {
      const controller = new AbortController();
      const started: PendingMediaWork<T> = {
        controller,
        readers: 0,
        result: Promise.resolve().then(() => {
          controller.signal.throwIfAborted();
          return run(controller.signal);
        }).finally(() => {
          if (this.pending.get(key) === started) this.pending.delete(key);
        }),
      };
      this.pending.set(key, started);
      work = started;
    }
    const current = work;
    current.readers++;
    let abort: (() => void) | undefined;
    try {
      if (!signal) return await current.result;
      return await new Promise<T>((resolve, reject) => {
        abort = () => reject(signal.reason);
        signal.addEventListener('abort', abort, { once: true });
        current.result.then(resolve, reject);
      });
    } finally {
      if (abort) signal?.removeEventListener('abort', abort);
      if (--current.readers === 0 && this.pending.get(key) === current) {
        this.pending.delete(key);
        current.controller.abort();
      }
    }
  }
}
