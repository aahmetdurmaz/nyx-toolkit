import { WebSocketServer } from 'ws';
import { MSG, validate } from '../agent/protocol.js';

const WS_OPEN = 1;

export function attachWs({
  server,
  registry,
  token,
  pingMs = 15000,
  offlineMs = 45000,
  onPtyOut = () => {},
  helloTimeoutMs = 5000,
}) {
  const wss = new WebSocketServer({ noServer: true });
  const sockets = new Map();

  function drain(agentId) {
    const entry = sockets.get(agentId);
    if (!entry || entry.ws.readyState !== WS_OPEN) return;
    let task;
    while ((task = registry.take(agentId))) {
      entry.ws.send(JSON.stringify({ type: MSG.TASK, id: task.id, cmd: task.cmd }));
    }
  }

  const unsubscribe = registry.onWork(drain);

  server.on('upgrade', (req, socket, head) => {
    wss.handleUpgrade(req, socket, head, (ws) => wss.emit('connection', ws, req));
  });

  wss.on('connection', (ws) => {
    let agentId = null;
    let alive = true;
    let pingTimer = null;

    const helloTimer = setTimeout(() => {
      if (!agentId) ws.terminate();
    }, helloTimeoutMs);

    function markDisconnected() {
      if (!agentId) return;
      const entry = sockets.get(agentId);
      if (!entry || entry.ws !== ws) return;
      sockets.delete(agentId);
      const agent = registry.getAgent(agentId);
      if (agent) agent.connected = false;
      registry.expireAgentTasks(agentId);
    }

    ws.on('message', (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw.toString());
      } catch {
        return;
      }
      if (!validate(msg).ok) return;

      if (msg.type === MSG.HELLO) {
        if (msg.token !== token) {
          ws.terminate();
          return;
        }
        clearTimeout(helloTimer);
        agentId = msg.id;
        registry.upsertAgent({
          id: msg.id,
          host: msg.host,
          user: msg.user,
          os: msg.os,
          tags: Array.isArray(msg.tags) ? msg.tags : [],
        });
        registry.setTransport(msg.id, 'ws');
        registry.getAgent(msg.id).connected = true;
        sockets.set(agentId, { ws });
        let misses = 0;
        pingTimer = setInterval(() => {
          if (!alive) {
            misses++;
            if (misses * pingMs >= offlineMs) {
              ws.terminate();
              return;
            }
          } else {
            misses = 0;
          }
          alive = false;
          ws.ping();
        }, pingMs);
        drain(agentId);
        return;
      }

      if (!agentId) return;

      if (msg.type === MSG.PONG) {
        alive = true;
        registry.touchAgent(agentId);
        return;
      }
      if (msg.type === MSG.DONE) {
        const state = ['done', 'error', 'timeout'].includes(msg.state) ? msg.state : 'done';
        registry.finishTask(msg.task, {
          state,
          exitCode: Number.isInteger(msg.exitCode) ? msg.exitCode : null,
          output: typeof msg.output === 'string' ? msg.output : '',
        });
        return;
      }
      if (msg.type === MSG.PTY_OUT) {
        onPtyOut(agentId, msg.data);
      }
    });

    ws.on('close', () => {
      clearTimeout(helloTimer);
      if (pingTimer) clearInterval(pingTimer);
      markDisconnected();
    });
    ws.on('error', () => {});
  });

  return {
    sendToAgent(agentId, payload) {
      const entry = sockets.get(agentId);
      if (!entry || entry.ws.readyState !== WS_OPEN) return false;
      entry.ws.send(JSON.stringify(payload));
      return true;
    },
    isConnected(agentId) {
      const entry = sockets.get(agentId);
      return Boolean(entry && entry.ws.readyState === WS_OPEN);
    },
    async close() {
      unsubscribe();
      for (const entry of sockets.values()) {
        try {
          entry.ws.close();
        } catch {
          /* ignore */
        }
      }
      await new Promise((resolve) => wss.close(resolve));
    },
  };
}
