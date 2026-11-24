import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { WebSocket } from 'ws';
import { attachWs } from '../../server/ws.js';
import { createRegistry } from '../../server/registry.js';

function boot(pingMs = 100) {
  const registry = createRegistry();
  const server = http.createServer();
  const ws = attachWs({ server, registry, token: 'secret', pingMs, offlineMs: 300 });
  return new Promise(res => server.listen(0, () => res({ registry, ws, server, port: server.address().port })));
}

test('hello olmadan baglanti kapanir', async () => {
  const { ws, server, port } = await boot();
  const client = new WebSocket(`ws://127.0.0.1:${port}`);
  const closed = new Promise(res => client.on('close', res));
  await closed;
  await ws.close(); server.close();
});

function waitFor(fn, ms = 3000) {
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

test('pong lastSeen gunceller', async () => {
  const { registry, ws, server, port } = await boot(5000);
  const client = new WebSocket(`ws://127.0.0.1:${port}`);
  client.on('open', () => client.send(JSON.stringify({ type: 'hello', token: 'secret', id: 'a1', host: 'h', user: 'u', os: 'win32', tags: [] })));
  await waitFor(() => registry.getAgent('a1'));
  registry.getAgent('a1').lastSeen = 1;
  client.send(JSON.stringify({ type: 'pong' }));
  await waitFor(() => registry.getAgent('a1').lastSeen > 1);
  client.close(); await ws.close(); server.close();
});

test('eski soketin kapanmasi yeni soketi bozmaz', async () => {
  const { registry, ws, server, port } = await boot(5000);
  const hello = { type: 'hello', token: 'secret', id: 'a1', host: 'h', user: 'u', os: 'win32', tags: [] };
  const first = new WebSocket(`ws://127.0.0.1:${port}`);
  first.on('open', () => first.send(JSON.stringify(hello)));
  await waitFor(() => registry.getAgent('a1') && registry.getAgent('a1').connected);
  const second = new WebSocket(`ws://127.0.0.1:${port}`);
  second.on('open', () => second.send(JSON.stringify(hello)));
  await new Promise((r) => setTimeout(r, 200));

  const task = registry.createTask({ agentId: 'a1', cmd: 'slow' });
  registry.enqueue('a1', task);
  registry.take('a1');

  first.close();
  await new Promise((r) => setTimeout(r, 150));

  assert.equal(registry.getAgent('a1').connected, true);
  assert.equal(registry.getTask(task.id).state, 'running');

  second.close(); await ws.close(); server.close();
});

test('hello sonrasi gorev push edilir', async () => {
  const { registry, ws, server, port } = await boot();
  registry.upsertAgent({ id: 'a1', host: 'h', user: 'u', os: 'win32' });
  const client = new WebSocket(`ws://127.0.0.1:${port}`);
  const got = new Promise(res => client.on('message', d => { const m = JSON.parse(d); if (m.type === 'task') res(m); }));
  client.on('open', () => client.send(JSON.stringify({ type: 'hello', token: 'secret', id: 'a1', host: 'h', user: 'u', os: 'win32', tags: [] })));
  await new Promise(r => setTimeout(r, 50));
  const task = registry.createTask({ agentId: 'a1', cmd: 'whoami' });
  registry.enqueue('a1', task); registry.pushTask('a1', task);
  const msg = await got;
  assert.equal(msg.cmd, 'whoami');
  client.close(); await ws.close(); server.close();
});
