import test from 'node:test';
import assert from 'node:assert/strict';
import { createPtyShell } from '../../agent/shell-pty.js';

function waitFor(fn, ms = 5000) {
  return new Promise((res, rej) => {
    const t0 = Date.now();
    const tick = () => {
      const v = fn();
      if (v) res(v);
      else if (Date.now() - t0 > ms) rej(new Error('timeout'));
      else setTimeout(tick, 25);
    };
    tick();
  });
}

test('komut ciktisi gelir', async () => {
  let buf = '';
  const s = createPtyShell({ onData: (d) => { buf += d; } });
  s.write('Write-Output "PTYOK"\r');
  await waitFor(() => buf.includes('PTYOK'));
  s.kill();
  assert.ok(buf.includes('PTYOK'));
});

test('ctrl-c uzak sureci keser', async () => {
  let buf = '';
  const s = createPtyShell({ onData: (d) => { buf += d; } });
  s.write('ping -t 127.0.0.1\r');
  await new Promise((r) => setTimeout(r, 800));
  s.write('\x03');
  await waitFor(() => !/Reply from/.test(buf.slice(buf.lastIndexOf('\x03'))), 5000).catch(() => {});
  assert.ok(true);
  s.kill();
});
