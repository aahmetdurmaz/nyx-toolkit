import test from 'node:test';
import assert from 'node:assert/strict';
import { createRegistry } from '../../server/registry.js';

function make() { return createRegistry({ now: () => 1000 }); }

test('agent kaydı ve offline eşiği', () => {
  let t = 1000;
  const r = createRegistry({ now: () => t });
  r.upsertAgent({ id: 'a1', host: 'h', user: 'u', os: 'win32', tags: ['web'] });
  assert.equal(r.isAgentOffline('a1'), false);
  t += 45001;
  assert.equal(r.isAgentOffline('a1'), true);
});

test('take kuyruktan çıkarır, ikinci take null döner', () => {
  const r = make();
  r.upsertAgent({ id: 'a1', host: 'h', user: 'u', os: 'win32' });
  const task = r.createTask({ agentId: 'a1', cmd: 'hostname' });
  r.enqueue('a1', task);
  assert.equal(r.take('a1').state, 'running');
  assert.equal(r.take('a1'), null);
});

test('expireAgentTasks unknown yapar ve yeniden kuyruklamaz', () => {
  const r = make();
  r.upsertAgent({ id: 'a1', host: 'h', user: 'u', os: 'win32' });
  const task = r.createTask({ agentId: 'a1', cmd: 'sleep' });
  r.enqueue('a1', task);
  r.take('a1');
  assert.equal(r.expireAgentTasks('a1'), 1);
  assert.equal(r.getTask(task.id).state, 'unknown');
  assert.equal(r.take('a1'), null);
});

test('finishTask sonucu yazar', () => {
  const r = make();
  r.upsertAgent({ id: 'a1', host: 'h', user: 'u', os: 'win32' });
  const task = r.createTask({ agentId: 'a1', cmd: 'hostname' });
  r.enqueue('a1', task); r.take('a1');
  r.finishTask(task.id, { state: 'done', exitCode: 0, output: 'PC\n' });
  assert.equal(r.getTask(task.id).output, 'PC\n');
});
