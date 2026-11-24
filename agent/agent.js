import os from 'node:os';
import { MSG } from './protocol.js';
import { createBatchShell } from './shell-batch.js';
import { createPtyShell } from './shell-pty.js';
import { connectWs } from './transport-ws.js';
import { startPolling } from './transport-poll.js';
import { createOutbox } from './result-outbox.js';

function parseArgs(argv) {
  const out = {
    server: null,
    token: process.env.C2_TOKEN,
    tags: [],
    id: os.hostname(),
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--server') out.server = argv[++i];
    else if (arg === '--token') out.token = argv[++i];
    else if (arg === '--id') out.id = argv[++i];
    else if (arg === '--tags') out.tags = String(argv[++i] || '').split(',').filter(Boolean);
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
if (!args.server || !args.token) {
  console.error('usage: node agent.js --server <url> --token <t> [--id name] [--tags a,b]');
  process.exit(1);
}

const hello = {
  id: args.id,
  host: os.hostname(),
  user: os.userInfo().username,
  os: process.platform,
  tags: args.tags,
};

const wsUrl = args.server.replace(/^http/, 'ws');
const httpUrl = args.server.replace(/^ws/, 'http');

const batch = createBatchShell();
let ptyShell = null;
let transport = null;
let polling = null;
let failures = 0;
let retryTimer = null;
let pollRetryTimer = null;

const outbox = createOutbox({
  send: async (payload) => {
    if (!transport) throw new Error('no-transport');
    await transport.send(payload);
  },
});

function ptyOut(b64) {
  if (!transport) return;
  Promise.resolve(transport.send({ type: MSG.PTY_OUT, data: b64 })).catch(() => {});
}

function ensurePty(cols = 120, rows = 30) {
  if (ptyShell) return ptyShell;
  ptyShell = createPtyShell({
    cols,
    rows,
    onData: (data) => ptyOut(Buffer.from(data, 'utf8').toString('base64')),
    onExit: () => {
      ptyShell = null;
    },
  });
  return ptyShell;
}

async function handleTask(task) {
  const result = await batch.run(task.cmd, task.id);
  outbox.enqueue({
    type: MSG.DONE,
    task: task.id,
    state: result.state,
    exitCode: result.exitCode,
    output: result.output,
  });
}

function handlePtyIn(b64) {
  ensurePty().write(Buffer.from(b64, 'base64').toString('utf8'));
}

function usePoll() {
  if (polling) return;
  polling = startPolling({
    server: httpUrl,
    token: args.token,
    hello,
    onTask: (task) => {
      handleTask(task);
    },
    onPtyIn: handlePtyIn,
  });
  transport = polling;
}

function scheduleRetry(delayMs) {
  if (retryTimer) return;
  retryTimer = setTimeout(() => {
    retryTimer = null;
    connectOnce();
  }, delayMs);
  if (retryTimer.unref) retryTimer.unref();
}

function connectOnce() {
  const conn = connectWs({
    server: wsUrl,
    token: args.token,
    hello,
    onTask: (task) => {
      handleTask(task);
    },
    onPtyIn: handlePtyIn,
    onPtyResize: (cols, rows) => {
      ensurePty(cols, rows).resize(cols, rows);
    },
    onPtyClose: () => {
      if (ptyShell) ptyShell.kill();
    },
    onOpen: () => {
      failures = 0;
      if (pollRetryTimer) {
        clearInterval(pollRetryTimer);
        pollRetryTimer = null;
      }
      if (retryTimer) {
        clearTimeout(retryTimer);
        retryTimer = null;
      }
      if (polling) {
        polling.stop();
        polling = null;
      }
      transport = conn;
      outbox.flush();
    },
    onClose: () => {
      if (transport === conn) transport = null;
      if (polling) return;
      failures++;
      if (failures >= 3) {
        usePoll();
        if (!pollRetryTimer) {
          pollRetryTimer = setInterval(() => connectOnce(), 30000);
          if (pollRetryTimer.unref) pollRetryTimer.unref();
        }
        return;
      }
      scheduleRetry(5000);
    },
  });
  if (!polling) transport = conn;
  return conn;
}

if (process.env.C2_FORCE_POLL === '1') {
  usePoll();
} else {
  connectOnce();
}

function shutdown() {
  if (ptyShell) ptyShell.kill();
  batch.kill();
  if (polling) polling.stop();
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
