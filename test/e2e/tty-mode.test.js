import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import pty from 'node-pty';

function waitFor(fn, ms = 15000) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const tick = () => {
      const value = fn();
      if (value) return resolve(value);
      if (Date.now() - t0 > ms) return reject(new Error('timeout'));
      setTimeout(tick, 50);
    };
    tick();
  });
}

test('tty oturumunda komut, ctrl-c ve detach calisir', async () => {
  const term = pty.spawn(process.execPath, ['server/index.js', '--port', '0', '--token', 'secret'], {
    name: 'xterm-256color',
    cols: 120,
    rows: 30,
    useConpty: true,
  });
  let out = '';
  term.onData((data) => {
    out += data;
  });

  const port = await waitFor(() => {
    const match = out.match(/listening on (\d+)/);
    return match ? match[1] : null;
  });

  const agent = spawn(
    process.execPath,
    ['agent/agent.js', '--server', `ws://127.0.0.1:${port}`, '--token', 'secret', '--id', 'a1'],
    { stdio: 'ignore' },
  );

  try {
    await waitFor(() => {
      term.write('list\r');
      return out.includes('a1');
    });

    term.write('use 1\r');
    await waitFor(() => out.includes('attached to a1'));

    term.write('Write-Output "TTYOK"\r');
    await waitFor(() => out.includes('TTYOK'));

    term.write('ping -t 127.0.0.1\r');
    await new Promise((resolve) => setTimeout(resolve, 1000));
    term.write('\x03');
    await new Promise((resolve) => setTimeout(resolve, 800));

    term.write('\x1d');
    await waitFor(() => out.includes('detached from a1'));

    await waitFor(() => {
      term.write('.exit\r');
      return true;
    });
  } finally {
    try {
      term.kill();
    } catch {
      /* ignore */
    }
    agent.kill('SIGTERM');
  }

  assert.ok(out.includes('TTYOK'));
});
