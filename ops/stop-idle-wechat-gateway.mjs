import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { setTimeout as delay } from 'node:timers/promises';
import Database from 'better-sqlite3';

const portalLifetime = 15 * 60_000;
const stepLength = 30_000;

export async function stopWhenPortalIdle(statePath, stop, {
  now = Date.now, pause = delay, maxWait = 20 * 60_000, onWait = () => {},
} = {}) {
  const db = new Database(statePath, { fileMustExist: true, timeout: 3000 });
  try {
    const latest = db.prepare('SELECT max(step) AS step FROM used_totp');
    const check = db.transaction(() => {
      const { step } = latest.get();
      // A step remains valid through the end of the following 30-second window.
      const expiry = step === null ? 0 : (step + 2) * stepLength + portalLifetime;
      if (now() < expiry) return expiry;
      // Keep the write lock until the old process stops so it cannot issue another session.
      stop();
    });
    const deadline = performance.now() + maxWait;
    let waiting = false;
    for (;;) {
      const expiry = check.immediate();
      if (expiry === undefined) return true;
      const remaining = deadline - performance.now();
      if (remaining <= 0) return false;
      if (!waiting) onWait();
      waiting = true;
      await pause(Math.max(1, Math.min(expiry - now(), remaining, 15_000)));
    }
  } finally {
    db.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    if (process.getuid?.() !== 0 || process.argv.length !== 3) throw new Error();
    const stopped = await stopWhenPortalIdle(process.argv[2], () => {
      execFileSync('/usr/bin/systemctl', ['stop', 'mcp-hub.service'], { stdio: 'inherit' });
    }, {
      onWait: () => console.log('Waiting for the management session window to expire before stopping the gateway.'),
    });
    if (!stopped) {
      console.error('Gateway update deferred because recent sign-ins may still have an active session.');
      process.exitCode = 75;
    }
  } catch {
    console.error('Gateway stop could not be coordinated with the authentication database.');
    process.exitCode = 1;
  }
}
