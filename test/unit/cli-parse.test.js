import test from 'node:test';
import assert from 'node:assert/strict';
import { parseCommand } from '../../server/cli.js';

test('komut ayristirma', () => {
  assert.deepEqual(parseCommand(''), { kind: 'empty' });
  assert.deepEqual(parseCommand('.exit'), { kind: 'directive', name: 'exit' });
  assert.deepEqual(parseCommand('list'), { kind: 'list' });
  assert.deepEqual(parseCommand('use 2'), { kind: 'use', target: '2' });
  assert.deepEqual(parseCommand('all "hostname"'), { kind: 'all', cmd: 'hostname' });
  assert.deepEqual(parseCommand('tag web "uptime"'), { kind: 'tag', tag: 'web', cmd: 'uptime' });
  assert.deepEqual(parseCommand('run 3 "ipconfig"'), { kind: 'run', target: '3', cmd: 'ipconfig' });
  assert.deepEqual(parseCommand('batch 7'), { kind: 'batch', id: '7' });
});
