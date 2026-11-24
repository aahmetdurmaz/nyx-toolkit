import test from 'node:test';
import assert from 'node:assert/strict';
import { startHttp } from '../../server/http.js';
import { attachWs } from '../../server/ws.js';
import { createRegistry } from '../../server/registry.js';
import { connectWs } from '../../agent/transport-ws.js';
import { startPolling } from '../../agent/transport-poll.js';

const HELLO = { id: 'a1', host: 'h', user: 'u', os: 'win32', tags: [] };

async function boot({ withWs = true } = {}) {
  const registry = createRegistry();
  const srv = await startHttp({ port: 0, registry, token: 'secret', pollHoldMs: 100 });
  let wsHandle = null;
  if (withWs) wsHandle = attachWs({ server: srv.server, registry, token: 'secret' });
  return { registry, srv, wsHandle };
}

function waitFor(fn, ms = 5000) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const tick = () => {
      if (fn()) return resolve();
      if (Date.now() - t0 > ms) return reject(new Error('timeout'));
      setTimeout(tick, 20);
    };
    tick();
  });
}

test('connectWs gorevi iletir', async () => {
  const { registry, srv, wsHandle } = await boot();
  let received = null;
  const conn = connectWs({
    server: `ws://127.0.0.1:${srv.port}`,
    token: 'secret',
    hello: HELLO,
    onTask: (t) => { received = t; },
    onPtyIn: () => {},
    onPtyResize: () => {},
    onPtyClose: () => {},
    onOpen: () => {},
    onClose: () => {},
  });
  await waitFor(() => registry.getAgent('a1') && registry.getAgent('a1').connected);
  const task = registry.createTask({ agentId: 'a1', cmd: 'whoami' });
  registry.enqueue('a1', task);
  registry.pushTask('a1', task);
  await waitFor(() => received !== null);
  assert.equal(received.cmd, 'whoami');
  conn.close();
  await wsHandle.close();
  await srv.close();
});

test('startPolling gorevi alir ve sonucu postalar', async () => {
  const { registry, srv } = await boot({ withWs: false });
  registry.upsertAgent({ id: 'a1', host: 'h', user: 'u', os: 'win32' });
  const received = [];
  const conn = startPolling({
    server: `http://127.0.0.1:${srv.port}`,
    token: 'secret',
    hello: HELLO,
    onTask: (t) => { received.push(t); },
    onPtyIn: () => {},
    intervalMs: 10,
  });
  const task = registry.createTask({ agentId: 'a1', cmd: 'hostname' });
  registry.enqueue('a1', task);
  registry.pushTask('a1', task);
  await waitFor(() => received.length === 1);
  assert.equal(received[0].cmd, 'hostname');
  await conn.send({ type: 'done', task: task.id, state: 'done', exitCode: 0, output: 'PC' });
  await waitFor(() => registry.getTask(task.id).state === 'done');
  assert.equal(registry.getTask(task.id).output, 'PC');
  conn.stop();
  await srv.close();
});
