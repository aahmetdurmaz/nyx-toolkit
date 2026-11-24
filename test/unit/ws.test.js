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
