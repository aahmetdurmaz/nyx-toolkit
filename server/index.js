import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRegistry } from './registry.js';
import { startHttp } from './http.js';
import { attachWs } from './ws.js';

export async function startServer({ port = 8080, token } = {}) {
  if (!token) throw new Error('token-required');

  const registry = createRegistry();
  const ptyOutListeners = new Set();
  const emitPtyOut = (agentId, data) => {
    for (const fn of ptyOutListeners) fn(agentId, data);
  };

  const httpHandle = await startHttp({ port, registry, token, onPtyOut: emitPtyOut });
  const wsHandle = attachWs({ server: httpHandle.server, registry, token, onPtyOut: emitPtyOut });

  return {
    port: httpHandle.port,
    registry,
    ws: wsHandle,
    onPtyOut(fn) {
      ptyOutListeners.add(fn);
      return () => ptyOutListeners.delete(fn);
    },
    async close() {
      await wsHandle.close();
      await httpHandle.close();
    },
  };
}

function parseArgs(argv) {
  const args = { port: 8080, token: process.env.C2_TOKEN };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--port') args.port = Number(argv[++i]);
    else if (argv[i] === '--token') args.token = argv[++i];
  }
  return args;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const args = parseArgs(process.argv.slice(2));
  if (!args.token) {
    console.error('token required: --token <t> or C2_TOKEN');
    process.exit(1);
  }
  const server = await startServer({ port: args.port, token: args.token });
  console.log(`listening on ${server.port}`);

  let shuttingDown = false;
  const shutdown = async () => {
    if (shuttingDown) return;
    shuttingDown = true;
    await server.close();
    process.exit(0);
  };

  const { startCli } = await import('./cli.js');
  startCli({
    registry: server.registry,
    sendToAgent: server.ws.sendToAgent,
    isConnected: server.ws.isConnected,
    pushPtyIn: server.registry.pushPtyIn,
    subscribePtyOut: server.onPtyOut,
    onExit: shutdown,
  });

  process.on('SIGTERM', shutdown);
}
