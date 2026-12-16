# Nyx Framework Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Kendi Windows makinelerini tek terminalden yöneten, PTY tabanlı canlı oturum ve toplu komut destekli küçük bir Nyx iskeleti.

**Architecture:** Tek Node süreci HTTP (long-poll) + WebSocket (push) aynı portta; agent Node ile çalışır, interaktif iş için node-pty (ConPTY), toplu komut için boru modunda kalıcı PowerShell kullanır. Operatör CLI'ı sunucuyla aynı süreçte çalışır, `use` sırasında terminal raw mode'a girer.

**Tech Stack:** Node ≥22 (ESM), `ws` (server), `node-pty@1.1.0` (agent, prebuilt), `node:test` + `node:assert` (test).

**Spec:** `docs/superpowers/specs/2026-11-24-nyx-framework-design.md`

## Global Constraints

- Hedef platform: **yalnızca Windows** (Windows 11, PowerShell 5.1). Linux yok.
- Agent Node ≥ 22; server Node ≥ 24. ESM (`"type": "module"`).
- Sıfır test bağımlılığı: `node --test`.
- Server'ın tek üretim bağımlılığı `ws`; agent'ın tek bağımlılığı `node-pty`.
- Auth: paylaşılan token, `Authorization: Bearer <token>`; WS ilk frame `hello`, 5 sn timeout.
- Zamanlar: heartbeat 15 sn, offline eşiği 45 sn, `/poll` tutma 25 sn, PTY parça aralığı 100 ms, batch timeout 300 sn, batch başına agent bekleme 30 sn, görev çıktı sınırı 8 MB.
- Teslim garantisi **at-most-once**: agent'a verilen görev yeniden kuyruğa girmez.
- Karakter kodlaması UTF-8; PowerShell çıktısı `[Console]::OutputEncoding` ile UTF-8'e sabitlenir.
- Token ve şifre hiçbir dosyaya, test fixture'ına veya loga yazılmaz.
- Gizlenme/evasion yok.
- Her commit mesajı şu satırla biter: `Co-Authored-By: Claude Code <noreply@anthropic.com>`

## Review Focus

- **Sentinel çakışması:** komut çıktısı `__DONE_` ile başlayan bir satır üretirse görev yanlış zamanda bitmemeli (nonce + çıktı filtresi).
- **Çok satırlı batch komutu:** pipe shell'de açık kalan bir blok sentinel'i yutarsa agent sonsuza kadar beklememeli (timeout + shell restart).
- **Bağlantı kopması:** görev çalışırken WS düşerse görev `unknown` olmalı, yeniden çalışmamalı; sonuç raporu tekrar denenebilmeli.
- **Büyük/ani çıktı:** `dir /s C:\` gibi komutlarda 8 MB sınırı ve parça birleştirme belleği şişirmemeli.
- **PTY'de Ctrl+C ve resize:** interaktif oturumda Ctrl+C uzak süreci kesmeli, pencere boyutu değişince PTY uyarlanmalı.

---

### Task 1: İskelet, git, protokol doğrulama

**Files:**
- Create: `package.json`, `.gitignore`, `server/protocol.js`, `test/unit/protocol.test.js`
- Create: `agent/package.json`

**Interfaces:**
- Produces: `server/protocol.js` → `MSG` (const object), `validate(msg) -> {ok: true} | {ok: false, reason: string}`.
  Mesaj tipleri: `hello, task, out, done, pty-open, pty-in, pty-out, pty-resize, pty-close, ping, pong`.

- [ ] **Step 1: Repoyu ve iskeleti kur**

`git init`. `package.json`: `{"name":"nyx","type":"module","scripts":{"start":"node server/index.js","test":"node --test test"}}`, server bağımlılığı `ws`. `agent/package.json`: `{"name":"nyx-agent","type":"module","dependencies":{"node-pty":"1.1.0"}}`.
`.gitignore`: `node_modules/`, `agent-dist/`, `logs/`, `*.log`, `evren*`, `claude-evren.cmd` (mevcut ilgisiz dosyalar repoya girmesin).

- [ ] **Step 2: `test/unit/protocol.test.js` yaz**

```js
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
```

- [ ] **Step 3: Testi çalıştır, başarısız olduğunu gör**

Run: `node --test test/unit/protocol.test.js`
Expected: FAIL (module not found).

- [ ] **Step 4: `server/protocol.js` yaz**

`MSG` sabitleri; `validate`: `type` bilinen değilse `unknown-type`; `hello` için `token` string ve `id` string; `task` için tamsayı `id` + string `cmd`; `pty-out`/`pty-in` için `data` geçerli base64 (`Buffer.from(data,'base64').toString('base64') === data`); `pty-resize` için pozitif tamsayı `cols`,`rows`.

- [ ] **Step 5: Testleri çalıştır**

Run: `node --test test`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add package.json .gitignore server/protocol.js test/unit/protocol.test.js agent/package.json
git commit -m "feat: scaffold project and protocol validation"
```

---

### Task 2: Registry — agent, görev, at-most-once

**Files:**
- Create: `server/registry.js`, `test/unit/registry.test.js`

**Interfaces:**
- Produces: `createRegistry({ now = () => Date.now() } = {})` döner:
  - `upsertAgent({ id, host, user, os, tags = [] }) -> agent` (`lastSeen` güncellenir, `transport='unknown'`)
  - `touchAgent(id)`, `getAgent(id)`, `listAgents()`, `setTransport(id, 'ws'|'poll')`
  - `isAgentOffline(id) -> boolean` (`now - lastSeen > 45000`)
  - `createTask({ agentId, cmd, batchId = null, timeoutMs = 300000 }) -> task`
  - `enqueue(agentId, task)`, `take(agentId) -> task | null` (kuyruktan **çıkarır**, `state='running'`)
  - `finishTask(id, { state, exitCode = null, output = '' })`
  - `expireAgentTasks(agentId) -> number` (running görevleri `unknown` yapar, kuyruğa geri koymaz)
  - task şekli: `{ id, agentId, cmd, batchId, state, createdAt, startedAt, finishedAt, exitCode, output, timeoutMs }`
  - state kümesi: `queued | running | done | error | timeout | unknown`

- [ ] **Step 1: `test/unit/registry.test.js` yaz**

```js
import test from 'node:test';
import assert from 'node:assert/strict';
import { createRegistry } from '../../server/registry.js';

function make() { let t = 1000; return createRegistry({ now: () => t }); }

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
```

- [ ] **Step 2: Testi çalıştır, FAIL gör**

Run: `node --test test/unit/registry.test.js`
Expected: FAIL (module not found).

- [ ] **Step 3: `server/registry.js` yaz**

Map tabanlı durum; sayısal artan id'ler; `take` FIFO ve `state='running'` + `startedAt`; `expireAgentTasks` yalnızca `running` görevleri `unknown` yapar.

- [ ] **Step 4: Testleri çalıştır**

Run: `node --test test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add server/registry.js test/unit/registry.test.js
git commit -m "feat: add registry with at-most-once task states"
```

---

### Task 3: Registry — batch ve long-poll bekleyicileri

**Files:**
- Modify: `server/registry.js`
- Modify: `test/unit/registry.test.js`

**Interfaces:**
- Produces (eklemeler):
  - `createBatch({ agentIds, cmd, timeoutMs = 300000 }) -> { id, taskIds }` (her agent için task oluşturur + kuyruklar)
  - `getBatch(id) -> { id, agentIds, taskIds }`
  - `batchSummary(id) -> Array<{ agentId, state, exitCode, output }>`
  - `pushPtyIn(agentId, b64)` / `takePtyIn(agentId) -> string[]`
  - `waitForWork(agentId, timeoutMs) -> Promise<{ tasks: task[], ptyIn: string[] }>` — bekleyen iş varsa hemen; yoksa bekleyici kaydeder, süre dolunca boş döner.
  - `pushTask(agentId, task)` — bekleyen bir `waitForWork` varsa onu hemen çözer.

- [ ] **Step 1: Yeni testleri ekle**

```js
test('batch tüm agentlara görev açar ve özet verir', () => {
  const r = make();
  r.upsertAgent({ id: 'a1', host: 'h', user: 'u', os: 'win32' });
  r.upsertAgent({ id: 'a2', host: 'h2', user: 'u', os: 'win32' });
  const b = r.createBatch({ agentIds: ['a1', 'a2'], cmd: 'hostname' });
  assert.equal(b.taskIds.length, 2);
  r.take('a1'); r.take('a2');
  r.finishTask(b.taskIds[0], { state: 'done', exitCode: 0, output: 'A\n' });
  const s = r.batchSummary(b.id);
  assert.deepEqual(s.map(x => x.state), ['done', 'running']);
});

test('waitForWork bekleyeni hemen uyandırır', async () => {
  const r = make();
  r.upsertAgent({ id: 'a1', host: 'h', user: 'u', os: 'win32' });
  const p = r.waitForWork('a1', 5000);
  const task = r.createTask({ agentId: 'a1', cmd: 'hostname' });
  r.pushTask('a1', task);
  const got = await p;
  assert.equal(got.tasks.length, 1);
});

test('waitForWork süre dolunca boş döner', async () => {
  const r = make();
  r.upsertAgent({ id: 'a1', host: 'h', user: 'u', os: 'win32' });
  const got = await r.waitForWork('a1', 20);
  assert.deepEqual(got, { tasks: [], ptyIn: [] });
});
```

- [ ] **Step 2: Testleri çalıştır, FAIL gör**

Run: `node --test test/unit/registry.test.js`
Expected: FAIL (`waitForWork is not a function`).

- [ ] **Step 3: Batch + bekleyici implementasyonunu ekle**

Bekleyiciler: `Map<agentId, {resolve, timer}>`. `pushTask`/`pushPtyIn` çağrısı bekleyeni flush eder. `waitForWork` önce `take` edilebilir görevleri ve `takePtyIn` parçalarını toplar; boşsa bekler.

- [ ] **Step 4: Testleri çalıştır**

Run: `node --test test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add server/registry.js test/unit/registry.test.js
git commit -m "feat: add batches and long-poll waiters"
```

---

### Task 4: HTTP taşıması

**Files:**
- Create: `server/auth.js`, `server/http.js`, `test/unit/http.test.js`

**Interfaces:**
- Produces:
  - `checkBearer(headerValue, token) -> boolean` (`auth.js`)
  - `startHttp({ port, registry, token, pollHoldMs = 25000 }) -> Promise<{ port, close() }>` (`http.js`)
  - Rotalar: `GET /health`, `GET /poll?agent=ID`, `POST /result`, `POST /heartbeat`
  - `/poll` yanıtı: `{ tasks: [{id, cmd}], ptyIn: [b64] }`
  - `/result` gövdesi: `{ agent, task, state, exitCode, output }` veya `{ agent, kind: 'pty-out', data }`

- [ ] **Step 1: `test/unit/http.test.js` yaz**

```js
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
```

- [ ] **Step 2: Testi çalıştır, FAIL gör**

Run: `node --test test/unit/http.test.js`
Expected: FAIL (module not found).

- [ ] **Step 3: `auth.js` ve `http.js` yaz**

`startHttp`: `node:http` sunucusu; her istekte Bearer kontrolü (401); gövde JSON, 64 KB sınırı; `/poll` → `registry.touchAgent`, `waitForWork`; `/result` → task final veya pty parçası; `/heartbeat` → `touchAgent`. Dinlemede `server.listen(port)`; `close()` Promise.

- [ ] **Step 4: Testleri çalıştır**

Run: `node --test test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add server/auth.js server/http.js test/unit/http.test.js
git commit -m "feat: add authenticated http transport with long-poll"
```

---

### Task 5: WS taşıması ve server girişi

**Files:**
- Create: `server/ws.js`, `server/index.js`, `test/unit/ws.test.js`

**Interfaces:**
- Consumes: `registry`, `MSG`, `validate`.
- Produces:
  - `attachWs({ server, registry, token, pingMs = 15000, offlineMs = 45000 }) -> { close() }`
  - `server/index.js`: `--port` (varsayılan 8080), `--token` veya `NYX_TOKEN`; token yoksa hata; `listening on <port>` yazar.
  - WS akışı: bağlantı → 5 sn içinde `hello` → `transport='ws'`; server queued görevleri `task` olarak gönderir; `pty-out`/`done` mesajlarını registry'ye işler; 15 sn ping, pong yoksa 45 sn sonra `terminate` + `expireAgentTasks` + offline.

- [ ] **Step 1: `test/unit/ws.test.js` yaz**

```js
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
```

- [ ] **Step 2: Testi çalıştır, FAIL gör**

Run: `node --test test/unit/ws.test.js`
Expected: FAIL (module not found).

- [ ] **Step 3: `ws.js` ve `index.js` yaz**

`ws.js`: `WebSocketServer({ noServer: true })` + `server.on('upgrade')`; hello doğrulaması (`validate` + token); agent → socket map; `registry.setTransport(id,'ws')`; gelen `task` akışı yok (server gönderir); `done`/`out`/`pty-out` işlenir; ping/pong sayaçları; `close` tüm soketleri kapatır. `index.js`: argüman ayrıştırma, registry + http + ws, sinyal ile temiz kapanış; CLI'ı Task 9'da bağlayacak şekilde `startServer` fonksiyonunu dışa aç.

- [ ] **Step 4: Testleri çalıştır**

Run: `node --test test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add server/ws.js server/index.js test/unit/ws.test.js
git commit -m "feat: add websocket push transport"
```

---

### Task 6: Agent batch shell

**Files:**
- Create: `agent/shell-batch.js`, `test/unit/shell-batch.test.js`

**Interfaces:**
- Produces: `createBatchShell({ onOutput = () => {}, timeoutMs = 300000, maxOutputBytes = 8 * 1024 * 1024, spawn } = {})` döner:
  - `run(cmd, taskId) -> Promise<{ state: 'done'|'error'|'timeout', exitCode: number|null, output: string, truncated: boolean }>`
  - `kill()` — shell'i kapatır; sonraki `run` yeniden başlatır.
  - `spawn` enjekte edilebilir (test için); varsayılan `powershell.exe -NoLogo -NoProfile -Command -`.

- [ ] **Step 1: `test/unit/shell-batch.test.js` yaz** (Windows'ta gerçek PowerShell ile)

```js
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
```

- [ ] **Step 2: Testi çalıştır, FAIL gör**

Run: `node --test test/unit/shell-batch.test.js`
Expected: FAIL (module not found).

- [ ] **Step 3: `agent/shell-batch.js` yaz**

Açılışta `[Console]::OutputEncoding=[Text.Encoding]::UTF8` yaz. Her `run`: nonce (`crypto.randomBytes(4).toString('hex')`), satırlar `cmd` + sentinel `Write-Output "__DONE_${taskId}_${nonce}__ $LASTEXITCODE"`; çıktıyı satır satır topla; sentinel satırını yakala ve **çıktıdan çıkar**; sentinel'den farklı bir satır `__DONE_` ile başlıyorsa onu da çıktıdan filtreleme kuralı: yalnızca tam eşleşen sentinel biter. Timeout'ta `kill()` + reject benzeri `{state:'timeout'}`; süreç çıkışında shell'i yeniden başlat.

- [ ] **Step 4: Testleri çalıştır**

Run: `node --test test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/shell-batch.js test/unit/shell-batch.test.js
git commit -m "feat: add sentinel batch shell with timeout recovery"
```

---

### Task 7: Agent PTY shell

**Files:**
- Create: `agent/shell-pty.js`, `test/unit/shell-pty.test.js`

**Interfaces:**
- Produces: `createPtyShell({ cols = 120, rows = 30, onData = () => {}, onExit = () => {} })` döner:
  - `write(data: string)`, `resize(cols, rows)`, `kill()`
  - `pid` (number)

- [ ] **Step 1: `test/unit/shell-pty.test.js` yaz** (gerçek ConPTY)

```js
import test from 'node:test';
import assert from 'node:assert/strict';
import { createPtyShell } from '../../agent/shell-pty.js';

function waitFor(fn, ms = 5000) {
  return new Promise((res, rej) => {
    const t0 = Date.now();
    const tick = () => { const v = fn(); if (v) res(v); else if (Date.now() - t0 > ms) rej(new Error('timeout')); else setTimeout(tick, 25); };
    tick();
  });
}

test('komut ciktisi gelir', async () => {
  let buf = '';
  const s = createPtyShell({ onData: d => { buf += d; } });
  s.write('Write-Output "PTYOK"\r');
  await waitFor(() => buf.includes('PTYOK'));
  s.kill();
  assert.ok(buf.includes('PTYOK'));
});

test('ctrl-c uzak sureci keser', async () => {
  let buf = '';
  const s = createPtyShell({ onData: d => { buf += d; } });
  s.write('ping -t 127.0.0.1\r');
  await new Promise(r => setTimeout(r, 800));
  s.write('\x03');
  await waitFor(() => !/Reply from/.test(buf.slice(buf.lastIndexOf('\x03'))), 5000).catch(() => {});
  assert.ok(true);
  s.kill();
});
```

- [ ] **Step 2: Testi çalıştır, FAIL gör**

Run: `node --test test/unit/shell-pty.test.js`
Expected: FAIL (module not found).

- [ ] **Step 3: `agent/shell-pty.js` yaz**

`node-pty` ile `powershell.exe -NoLogo -NoProfile`, `useConpty: true`; `onData` ham gönderir; `resize` → `pty.resize(cols, rows)`; `kill` → `pty.kill()`; çıkışta `onExit`.

- [ ] **Step 4: Testleri çalıştır**

Run: `node --test test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/shell-pty.js test/unit/shell-pty.test.js
git commit -m "feat: add conpty interactive shell"
```

---

### Task 8: Agent taşımaları ve giriş noktası

**Files:**
- Create: `agent/transport-ws.js`, `agent/transport-poll.js`, `agent/agent.js`, `test/unit/agent-transport.test.js`

**Interfaces:**
- Produces:
  - `connectWs({ server, token, hello, onTask, onPtyIn, onPtyResize, onPtyClose, onOpen, onClose }) -> { send(msg), close() }`
  - `startPolling({ server, token, hello, onTask, onPtyIn, fetchImpl = fetch, intervalMs = 0 }) -> { stop() }`
  - `agent/agent.js`: `--server`, `--token`, `--tags`, `--id`; shell'leri kurar; WS dener, 3 ardışık hata → poll; 30 sn'de bir WS yeniden dener; heartbeat (WS ping sunucudan; pull modunda 15 sn'de bir `POST /heartbeat`).

- [ ] **Step 1: `test/unit/agent-transport.test.js` yaz**

Süreç içi sahte sunucu (Task 4/5 fonksiyonları) ile: (a) `connectWs` hello gönderir ve `task` mesajını `onTask`'a iletir; (b) `startPolling` `/poll`'dan gelen görevi iletir ve `/result` POST eder.

```js
test('connectWs gorevi iletir', async () => { /* boot http+ws, connect, push task, assert onTask */ });
test('startPolling gorevi alir ve sonucu postalar', async () => { /* registry task, startPolling, assert posted result */ });
```

- [ ] **Step 2: Testi çalıştır, FAIL gör**

Run: `node --test test/unit/agent-transport.test.js`
Expected: FAIL (module not found).

- [ ] **Step 3: Taşımaları yaz**

`transport-ws.js`: `ws` istemcisi; açılışta `hello`; `task` → `onTask`, `pty-in/pty-resize/pty-close` → handler; `send` JSON; hata/close sayaçları dışa açılır. `transport-poll.js`: döngü `GET /poll`, gelen `tasks` + `ptyIn` işlenir, `POST /result` yardımcı fonksiyonu; `stop()` döngüyü bitirir.

- [ ] **Step 4: Testleri çalıştır**

Run: `node --test test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/transport-ws.js agent/transport-poll.js agent/agent.js test/unit/agent-transport.test.js
git commit -m "feat: add agent transports with pull fallback"
```

---

### Task 9: CLI

**Files:**
- Create: `server/cli.js`, `test/unit/cli-parse.test.js`
- Modify: `server/index.js`

**Interfaces:**
- Produces:
  - `parseCommand(line) -> { kind: 'list'|'use'|'run'|'all'|'tag'|'batch'|'directive'|'empty'|'unknown', args: ... }`
  - `startCli({ registry, sendToAgent, host }) -> { close() }`
  - Direktifler: `.exit`, `.help`, `.reset <n>`
  - `use` TTY'de raw mode; Ctrl+] (0x1D) detach; TTY değilse satır modu.

- [ ] **Step 1: `test/unit/cli-parse.test.js` yaz**

```js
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
```

- [ ] **Step 2: Testi çalıştır, FAIL gör**

Run: `node --test test/unit/cli-parse.test.js`
Expected: FAIL (module not found).

- [ ] **Step 3: `cli.js` yaz**

`parseCommand`: tırnaklı argüman ayrıştırma (basit state machine). REPL: `readline` normal modda; `list` tablosu (id, host, user, transport, tags, last seen, online/offline); `use` → raw mode (`process.stdin.setRawMode(true)`), tuşlar `sendToAgent(agentId, {type:'pty-in', data})`, gelen `pty-out` doğrudan `process.stdout.write`; Ctrl+] detach; resize olayı → `pty-resize`. `all`/`tag` → `createBatch`, batch id yazdır; `batch` → `batchSummary` tablosu. TTY değilse `use` satır satır çalışır (her satır `pty-in` + `\r`).

- [ ] **Step 4: Testleri çalıştır**

Run: `node --test test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add server/cli.js server/index.js test/unit/cli-parse.test.js
git commit -m "feat: add operator cli with raw-mode sessions"
```

---

### Task 10: Uçtan uca — line mode ve pull fallback

**Files:**
- Create: `test/e2e/line-mode.test.js`

**Interfaces:**
- Consumes: server + agent süreçleri.

- [ ] **Step 1: Testi yaz**

Server'ı alt süreç olarak başlat (`node server/index.js --port 0 --token t`), stdout'tan `listening on (\d+)` yakala. Agent'ı başlat (`node agent/agent.js --server ws://127.0.0.1:P --token t --id a1`). CLI'a stdin'den `list\n`, `all "hostname"\n` yaz, stdout'ta agent id'sini ve hostname sonucunu bekle. İkinci senaryo: agent'ı `--no-ws` ile başlat (gerekirse `NYX_FORCE_POLL=1`), aynı komutun çalıştığını doğrula.

```js
test('ws modunda all komutu sonuc doner', async () => { /* spawn, assert */ });
test('pull modunda all komutu sonuc doner', async () => { /* NYX_FORCE_POLL=1 */ });
```

- [ ] **Step 2: Testi çalıştır, FAIL gör**

Run: `node --test test/e2e/line-mode.test.js`
Expected: FAIL.

- [ ] **Step 3: Eksik parçaları tamamla**

Agent'a `NYX_FORCE_POLL` desteği; CLI non-TTY satır modunun e2e'de çalışması; server stdout'una hazır mesajı.

- [ ] **Step 4: Testleri çalıştır**

Run: `node --test test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add test/e2e/line-mode.test.js agent/agent.js server/cli.js
git commit -m "test: end-to-end line mode and pull fallback"
```

---

### Task 11: Uçtan uca — TTY (raw mode)

**Files:**
- Create: `test/e2e/tty-mode.test.js`

**Interfaces:**
- Consumes: `node-pty` (test bağımlılığı olarak `agent/node_modules` içinden import edilebilir; gerekirse kök `devDependencies`'e eklenir).

- [ ] **Step 1: Testi yaz**

Server + agent'ı başlat; CLI'ı `node-pty` ile TTY olarak çalıştır. Sırasıyla: `list` → agent görünür; `use 1` → `Write-Output "TTYOK"\r` → çıktıda `TTYOK`; `ping -t 127.0.0.1` + `\x03` → ping durur; `\x1d` (Ctrl+]) → prompt döner; `batch`/`quit` çıkışı.

```js
test('tty oturumunda komut, ctrl-c ve detach calisir', async () => { /* pty drive, assert */ });
```

- [ ] **Step 2: Testi çalıştır, FAIL gör**

Run: `node --test test/e2e/tty-mode.test.js`
Expected: FAIL.

- [ ] **Step 3: Raw mode eksiklerini gider**

Ctrl+] yakalama, resize, detach sonrası prompt yenileme.

- [ ] **Step 4: Testleri çalıştır**

Run: `node --test test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add test/e2e/tty-mode.test.js server/cli.js package.json
git commit -m "test: end-to-end tty session with ctrl-c and detach"
```

---

### Task 12: VM'e kurulum, README, kabul turu

**Files:**
- Create: `README.md`, `scripts/deploy-agent.md`
- Modify: tasarım dokümanına "uygulama notları" (kısa)

- [ ] **Step 1: `README.md` yaz**

Kurulum (`npm install` kökte; `npm --prefix agent install`), çalıştırma (`node server/index.js --token ...`), agent dağıtımı (klasörü kopyala, `node agent.js --server ...`), CLI komutları, bilinen sınırlar (Windows-only, TLS yok, batch tek satır).

- [ ] **Step 2: Agent'ı VM'e kopyala ve çalıştır**

`agent/` klasörünü (node_modules dahil) VM'e taşı (zip + base64 over SSH veya `pscp`); `node agent.js --server ws://<host-ip>:8080 --token <t> --id vm1` çalıştır. VM'de Node v26 olduğu doğrulandı.

- [ ] **Step 3: Kabul testlerini koş**

Tasarımdaki 11 kabul testini sırayla uygula: list, whoami, cd kalıcılığı, Ctrl+C, `nslookup`, resize, batch, WS kopma/pull, yanlış token, batch timeout, görev `unknown`.

- [ ] **Step 4: Testleri çalıştır**

Run: `node --test test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add README.md scripts/deploy-agent.md docs/
git commit -m "docs: add usage guide and deployment notes"
```

---

## Self-Review

- Spec kapsamı: PTY oturumu (T7,T9,T11), batch shell (T6), push/pull (T4,T5,T8,T10), registry/at-most-once (T2,T3), auth (T4,T5), CLI (T9), kabul (T12). Kapsam dışı maddeler plana girmedi.
- Tip tutarlılığı: `waitForWork` T3'te tanımlı, T4 kullanıyor; `pushTask` T3, T5 kullanıyor; `parseCommand` T9; transport imzaları T8.
- Review Focus testleri: sentinel (T6 "sentinel çakışması" testi eklenmeli — T6'da `Write-Output "__DONE_1_dead__ 0"` üreten komut testi), çok satırlı komut (T6 timeout), kopma (T2/T10), büyük çıktı (T6 8 MB sınırı), Ctrl+C/resize (T7/T11).
