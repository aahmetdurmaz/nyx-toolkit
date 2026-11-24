import test from 'node:test';
import assert from 'node:assert/strict';
import { createBatchShell } from '../../agent/shell-batch.js';

test('komut calisir ve exit code doner', async () => {
  const s = createBatchShell();
  const r = await s.run('Write-Output "hi"', 1);
  assert.equal(r.state, 'done');
  assert.equal(r.exitCode, 0);
  assert.equal(r.output.trim(), 'hi');
  s.kill();
});

test('cd durumu korunur', async () => {
  const s = createBatchShell();
  await s.run('cd C:\\', 1);
  const r = await s.run('(Get-Location).Path', 2);
  assert.equal(r.output.trim(), 'C:\\');
  s.kill();
});

test('basarisiz komutun exit code u tasinir', async () => {
  const s = createBatchShell();
  const r = await s.run('cmd /c exit 3', 1);
  assert.equal(r.exitCode, 3);
  s.kill();
});

test('timeout shelli yeniden baslatir', async () => {
  const s = createBatchShell({ timeoutMs: 300 });
  const r = await s.run('Start-Sleep -Seconds 10', 1);
  assert.equal(r.state, 'timeout');
  const r2 = await s.run('Write-Output "alive"', 2);
  assert.equal(r2.output.trim(), 'alive');
  s.kill();
});

test('cikti sentinel onekine benzerse gorev yanlis bitmez', async () => {
  const s = createBatchShell();
  const r = await s.run('Write-Output "__DONE_1_dead__ 0"', 1);
  assert.equal(r.state, 'done');
  assert.equal(r.exitCode, 0);
  assert.ok(r.output.includes('__DONE_1_dead__ 0'));
  s.kill();
});

test('8 MB cikti kirpilir ve uyari doner', async () => {
  const s = createBatchShell();
  const r = await s.run('$s = "x" * 9000000; Write-Output $s', 1);
  assert.ok(r.output.length <= 8 * 1024 * 1024);
  assert.ok(r.truncated === true);
  s.kill();
});
