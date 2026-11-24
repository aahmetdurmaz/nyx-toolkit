import test from 'node:test';
import assert from 'node:assert/strict';
import { startHttp } from '../../server/http.js';
import { createRegistry } from '../../server/registry.js';

test('401 without token', async () => {
  const registry = createRegistry();
  const srv = await startHttp({ port: 0, registry, token: 'secret', pollHoldMs: 50 });
  const res = await fetch(`http://127.0.0.1:${srv.port}/health`);
  assert.equal(res.status, 401);
  await srv.close();
});

test('health ok with token', async () => {
  const registry = createRegistry();
  const srv = await startHttp({ port: 0, registry, token: 'secret', pollHoldMs: 50 });
  const res = await fetch(`http://127.0.0.1:${srv.port}/health`, { headers: { Authorization: 'Bearer secret' } });
  assert.equal(res.status, 200);
  await srv.close();
});

test('buyuk result govdesi kabul edilir', async () => {
  const registry = createRegistry();
  registry.upsertAgent({ id: 'a1', host: 'h', user: 'u', os: 'win32' });
  const task = registry.createTask({ agentId: 'a1', cmd: 'big' });
  registry.enqueue('a1', task);
  registry.take('a1');
  const srv = await startHttp({ port: 0, registry, token: 'secret', pollHoldMs: 50 });
  const output = 'x'.repeat(200000);
  const res = await fetch(`http://127.0.0.1:${srv.port}/result`, {
    method: 'POST',
    headers: { Authorization: 'Bearer secret', 'content-type': 'application/json' },
    body: JSON.stringify({ agent: 'a1', task: task.id, state: 'done', exitCode: 0, output }),
  });
  assert.equal(res.status, 200);
  assert.equal(registry.getTask(task.id).output.length, 200000);
  await srv.close();
});

test('poll returns queued task and marks running', async () => {
  const registry = createRegistry();
  registry.upsertAgent({ id: 'a1', host: 'h', user: 'u', os: 'win32' });
  const task = registry.createTask({ agentId: 'a1', cmd: 'whoami' });
  registry.enqueue('a1', task);
  const srv = await startHttp({ port: 0, registry, token: 'secret', pollHoldMs: 50 });
  const res = await fetch(`http://127.0.0.1:${srv.port}/poll?agent=a1`, { headers: { Authorization: 'Bearer secret' } });
  const body = await res.json();
  assert.deepEqual(body.tasks, [{ id: task.id, cmd: 'whoami' }]);
  assert.equal(registry.getTask(task.id).state, 'running');
  await srv.close();
});
