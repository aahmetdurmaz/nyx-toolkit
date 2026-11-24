import { MSG } from '../server/protocol.js';

export function startPolling({
  server,
  token,
  hello,
  onTask,
  onPtyIn = () => {},
  fetchImpl = fetch,
  intervalMs = 0,
  heartbeatMs = 15000,
}) {
  const base = server.replace(/\/$/, '').replace(/^ws/, 'http');
  const headers = { Authorization: `Bearer ${token}` };
  let stopped = false;

  async function post(path, body) {
    return fetchImpl(`${base}${path}`, {
      method: 'POST',
      headers: { ...headers, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });
  }

  async function register() {
    try {
      await post('/heartbeat', {
        agent: hello.id,
        host: hello.host,
        user: hello.user,
        os: hello.os,
        tags: hello.tags,
      });
    } catch {
      /* ignore */
    }
  }

  async function loop() {
    while (!stopped) {
      try {
        const res = await fetchImpl(
          `${base}/poll?agent=${encodeURIComponent(hello.id)}`,
          { headers },
        );
        if (res.ok) {
          const body = await res.json();
          for (const task of body.tasks || []) onTask(task);
          for (const chunk of body.ptyIn || []) onPtyIn(chunk);
        }
      } catch {
        /* ignore transient failures */
      }
      if (!stopped && intervalMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, intervalMs));
      }
    }
  }

  register();
  loop();
  const heartbeat = setInterval(register, heartbeatMs);
  if (heartbeat.unref) heartbeat.unref();

  return {
    stop() {
      stopped = true;
      clearInterval(heartbeat);
    },
    async send(msg) {
      if (msg.type === MSG.PTY_OUT) {
        return post('/result', { agent: hello.id, kind: 'pty-out', data: msg.data });
      }
      if (msg.type === MSG.DONE) {
        return post('/result', {
          agent: hello.id,
          task: msg.task,
          state: msg.state || 'done',
          exitCode: Number.isInteger(msg.exitCode) ? msg.exitCode : null,
          output: typeof msg.output === 'string' ? msg.output : '',
        });
      }
      return undefined;
    },
  };
}
