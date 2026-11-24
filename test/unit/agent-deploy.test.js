import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync, existsSync } from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const agentDir = path.join(root, 'agent');

test('agent klasoru kendi kendine yeterli', () => {
  assert.ok(existsSync(path.join(agentDir, 'protocol.js')), 'agent/protocol.js olmali');

  const pkg = JSON.parse(readFileSync(path.join(agentDir, 'package.json'), 'utf8'));
  assert.ok(pkg.dependencies.ws, 'ws bagimliligi agent paketinde olmali');
  assert.ok(pkg.dependencies['node-pty'], 'node-pty bagimliligi agent paketinde olmali');

  for (const file of readdirSync(agentDir).filter((name) => name.endsWith('.js'))) {
    const source = readFileSync(path.join(agentDir, file), 'utf8');
    assert.ok(!source.includes('../server/'), `${file} server klasorune bagimli olmamali`);
  }
});
