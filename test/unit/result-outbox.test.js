import test from 'node:test';
import assert from 'node:assert/strict';
import { createOutbox } from '../../agent/result-outbox.js';

function waitFor(fn, ms = 1000) {
  return new Promise((resolve, reject) => {
    const t0 = Date.now();
    const tick = () => {
      if (fn()) return resolve();
      if (Date.now() - t0 > ms) return reject(new Error('timeout'));
      setTimeout(tick, 5);
    };
    tick();
  });
}

test('basarisiz gonderim tekrar denenir ve sonunda iletilir', async () => {
  let attempts = 0;
  const sent = [];
  const outbox = createOutbox({
    send: async (item) => {
      attempts++;
      if (attempts < 2) throw new Error('network');
      sent.push(item);
    },
    retryMs: 10,
  });

  outbox.enqueue({ task: 1, output: 'x' });
  await waitFor(() => sent.length === 1);
  assert.equal(attempts, 2);
  assert.deepEqual(sent[0], { task: 1, output: 'x' });
});

test('bekleyen is varken yeni gonderim kuyruga eklenir', async () => {
  const sent = [];
  let down = true;
  const outbox = createOutbox({
    send: async (item) => {
      if (down) throw new Error('network');
      sent.push(item);
    },
    retryMs: 10,
  });

  outbox.enqueue({ task: 1 });
  outbox.enqueue({ task: 2 });
  await new Promise((r) => setTimeout(r, 30));
  down = false;
  await waitFor(() => sent.length === 2, 2000);
  assert.deepEqual(sent.map((i) => i.task), [1, 2]);
});
