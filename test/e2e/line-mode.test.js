import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import os from 'node:os';

const TOKEN = 'secret';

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

function startProcess(args, extraEnv = {}) {
  const proc = spawn(process.execPath, args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...process.env, ...extraEnv },
  });
  const state = { out: '' };
  proc.stdout.on('data', (data) => {
    state.out += data.toString();
  });
  proc.stderr.on('data', (data) => {
    state.out += data.toString();
  });
  return { proc, state };
}

async function runScenario({ forcePoll }) {
  const server = startProcess(['server/index.js', '--port', '0', '--token', TOKEN]);
  const port = Number(await waitFor(() => {
    const match = server.state.out.match(/listening on (\d+)/);
    return match ? match[1] : null;
  }));

  const agent = startProcess(
    ['agent/agent.js', '--server', `ws://127.0.0.1:${port}`, '--token', TOKEN, '--id', 'a1'],
    forcePoll ? { C2_FORCE_POLL: '1' } : {},
  );

  try {
    await waitFor(() => {
      server.proc.stdin.write('list\n');
      return server.state.out.includes('a1');
    });

    server.proc.stdin.write('all "hostname"\n');
    const batchId = await waitFor(() => {
      const match = server.state.out.match(/batch (\d+)/);
      return match ? match[1] : null;
    });

    const hostname = os.hostname();
    let sawResult = false;
    await waitFor(() => {
      server.proc.stdin.write(`batch ${batchId}\n`);
      if (server.state.out.includes(hostname)) {
        sawResult = true;
      }
      return sawResult;
    });
    assert.ok(sawResult, 'batch summary contains hostname');
  } finally {
    agent.proc.kill('SIGTERM');
    server.proc.kill('SIGTERM');
  }
}

test('ws modunda all komutu sonuc doner', async () => {
  await runScenario({ forcePoll: false });
});

test('pull modunda all komutu sonuc doner', async () => {
  await runScenario({ forcePoll: true });
});
