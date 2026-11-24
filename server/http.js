import http from 'node:http';
import { checkBearer } from './auth.js';

const MAX_BODY = 64 * 1024;
const MAX_RESULT_BODY = 16 * 1024 * 1024;
const FINAL_STATES = new Set(['done', 'error', 'timeout']);

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
  res.end(body);
}

function readJson(req, limit = MAX_BODY) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error('body-too-large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch {
        reject(new Error('bad-json'));
      }
    });
    req.on('error', reject);
  });
}

export function startHttp({ port, registry, token, pollHoldMs = 25000, onPtyOut = () => {} }) {
  const server = http.createServer(async (req, res) => {
    if (!checkBearer(req.headers.authorization, token)) {
      return sendJson(res, 401, { error: 'unauthorized' });
    }

    const url = new URL(req.url, 'http://localhost');

    try {
      if (req.method === 'GET' && url.pathname === '/health') {
        return sendJson(res, 200, { ok: true });
      }

      if (req.method === 'GET' && url.pathname === '/poll') {
        const agent = url.searchParams.get('agent');
        if (!agent) return sendJson(res, 400, { error: 'agent-required' });
        registry.touchAgent(agent);
        const work = await registry.waitForWork(agent, pollHoldMs);
        return sendJson(res, 200, {
          tasks: work.tasks.map((t) => ({ id: t.id, cmd: t.cmd })),
          ptyIn: work.ptyIn,
        });
      }

      if (req.method === 'POST' && url.pathname === '/result') {
        const body = await readJson(req, MAX_RESULT_BODY);
        if (!body.agent) return sendJson(res, 400, { error: 'agent-required' });
        if (body.kind === 'pty-out') {
          if (typeof body.data !== 'string') return sendJson(res, 400, { error: 'data-required' });
          onPtyOut(body.agent, body.data);
          return sendJson(res, 200, { ok: true });
        }
        if (!Number.isInteger(body.task)) return sendJson(res, 400, { error: 'task-required' });
        if (!FINAL_STATES.has(body.state)) return sendJson(res, 400, { error: 'state-invalid' });
        registry.finishTask(body.task, {
          state: body.state,
          exitCode: Number.isInteger(body.exitCode) ? body.exitCode : null,
          output: typeof body.output === 'string' ? body.output : '',
        });
        return sendJson(res, 200, { ok: true });
      }

      if (req.method === 'POST' && url.pathname === '/heartbeat') {
        const body = await readJson(req);
        if (body.agent) {
          if (!registry.getAgent(body.agent)) {
            registry.upsertAgent({
              id: body.agent,
              host: body.host || '',
              user: body.user || '',
              os: body.os || '',
              tags: Array.isArray(body.tags) ? body.tags : [],
            });
            registry.setTransport(body.agent, 'poll');
          }
          registry.touchAgent(body.agent);
        }
        return sendJson(res, 200, { ok: true });
      }

      return sendJson(res, 404, { error: 'not-found' });
    } catch (err) {
      const reason = err && err.message ? err.message : 'bad-request';
      return sendJson(res, 400, { error: reason });
    }
  });

  return new Promise((resolve) => {
    server.listen(port, '0.0.0.0', () => {
      resolve({
        port: server.address().port,
        server,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}
