import test from 'node:test';
import assert from 'node:assert/strict';
import { MSG, validate } from '../../server/protocol.js';

test('bilinmeyen tip reddedilir', () => {
  assert.deepEqual(validate({ type: 'nope' }), { ok: false, reason: 'unknown-type' });
});

test('hello token ister', () => {
  assert.equal(validate({ type: MSG.HELLO }).ok, false);
  assert.equal(validate({ type: MSG.HELLO, token: 't', id: 'a1' }).ok, true);
});

test('task id ve cmd ister', () => {
  assert.equal(validate({ type: MSG.TASK, id: 1 }).ok, false);
  assert.equal(validate({ type: MSG.TASK, id: 1, cmd: 'whoami' }).ok, true);
});

test('pty-out base64 data ister', () => {
  assert.equal(validate({ type: MSG.PTY_OUT, data: '!!' }).ok, false);
  assert.equal(validate({ type: MSG.PTY_OUT, data: 'aGk=' }).ok, true);
});
