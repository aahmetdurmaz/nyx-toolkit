import readline from 'node:readline';
import { MSG } from '../agent/protocol.js';

export function tokenize(line) {
  const out = [];
  let current = '';
  let quoted = false;
  for (const ch of line.trim()) {
    if (ch === '"') {
      quoted = !quoted;
      continue;
    }
    if (!quoted && /\s/.test(ch)) {
      if (current) {
        out.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }
  if (current) out.push(current);
  return out;
}

export function parseCommand(line) {
  const trimmed = String(line || '').trim();
  if (!trimmed) return { kind: 'empty' };
  if (trimmed.startsWith('.')) {
    const parts = trimmed.slice(1).split(/\s+/).filter(Boolean);
    const directive = { kind: 'directive', name: parts[0] || '' };
    if (parts.length > 1) directive.args = parts.slice(1);
    return directive;
  }

  const tokens = tokenize(trimmed);
  const [head, ...rest] = tokens;

  switch (head) {
    case 'list':
      return { kind: 'list' };
    case 'use':
      return rest.length === 1 ? { kind: 'use', target: rest[0] } : { kind: 'unknown', raw: trimmed };
    case 'run':
      return rest.length >= 2
        ? { kind: 'run', target: rest[0], cmd: rest.slice(1).join(' ') }
        : { kind: 'unknown', raw: trimmed };
    case 'all':
      return rest.length >= 1 ? { kind: 'all', cmd: rest.join(' ') } : { kind: 'unknown', raw: trimmed };
    case 'tag':
      return rest.length >= 2
        ? { kind: 'tag', tag: rest[0], cmd: rest.slice(1).join(' ') }
        : { kind: 'unknown', raw: trimmed };
    case 'batch':
      return rest.length === 1 ? { kind: 'batch', id: rest[0] } : { kind: 'unknown', raw: trimmed };
    default:
      return { kind: 'unknown', raw: trimmed };
  }
}

function b64(text) {
  return Buffer.from(text, 'utf8').toString('base64');
}

export function startCli({
  registry,
  sendToAgent = () => false,
  isConnected = () => false,
  pushPtyIn = () => {},
  subscribePtyOut = () => () => {},
  input = process.stdin,
  output = process.stdout,
  prompt = 'c2> ',
  onExit = () => {},
} = {}) {
  const rl = readline.createInterface({ input, output, prompt, terminal: Boolean(input.isTTY) });
  let session = null;
  let rawHandler = null;

  const unsubscribe = subscribePtyOut((agentId, data) => {
    if (!session || session.agentId !== agentId) return;
    let text = Buffer.from(data, 'base64').toString('utf8');
    if (session.raw) {
      // Uzak ConPTY Win32 input mode'u açarsa yerel konsol girdisi kayıt
      // biçimine döner ve Ctrl+] ham bayt olarak gelmez; bu diziyi göstermeyiz.
      text = text.split('\x1b[?9001h').join('');
    }
    output.write(Buffer.from(text, 'utf8'));
  });

  function resolveAgent(target) {
    const text = String(target);
    if (/^\d+$/.test(text)) {
      const list = registry.listAgents();
      return list[Number(text) - 1] || null;
    }
    return registry.listAgents().find((a) => a.id === text || a.host === text) || null;
  }

  function sendPtyIn(agentId, bytes) {
    const data = Buffer.isBuffer(bytes) ? bytes : Buffer.from(String(bytes), 'utf8');
    const encoded = data.toString('base64');
    if (isConnected(agentId)) {
      sendToAgent(agentId, { type: MSG.PTY_IN, data: encoded });
    } else {
      pushPtyIn(agentId, encoded);
    }
  }

  function sendResize(agentId) {
    const cols = output.columns || 120;
    const rows = output.rows || 30;
    if (isConnected(agentId)) {
      sendToAgent(agentId, { type: MSG.PTY_RESIZE, cols, rows });
    }
  }

  function printList() {
    const agents = registry.listAgents();
    if (agents.length === 0) {
      output.write('no agents\n');
      return;
    }
    output.write('#  id                 host                 user        transport  state    tags\n');
    agents.forEach((agent, index) => {
      const state = registry.isAgentOffline(agent.id) ? 'offline' : 'online';
      output.write(
        `${String(index + 1).padEnd(2)} ${agent.id.padEnd(18)} ${String(agent.host).padEnd(20)} ${String(agent.user).padEnd(11)} ${String(agent.transport).padEnd(10)} ${state.padEnd(8)} ${(agent.tags || []).join(',')}\n`,
      );
    });
  }

  function enterSession(agent) {
    session = { agentId: agent.id, raw: false };
    output.write(`-- attached to ${agent.id} (${agent.host}). Ctrl+] to detach --\n`);

    if (input.isTTY && typeof input.setRawMode === 'function') {
      session.raw = true;
      rl.pause();
      if (output.isTTY) output.write('\x1b[?9001l');
      input.setRawMode(true);
      input.resume();
      sendResize(agent.id);
      rawHandler = (chunk) => {
        for (const byte of chunk) {
          if (byte === 0x1d) {
            detach();
            return;
          }
        }
        sendPtyIn(agent.id, chunk);
      };
      input.on('data', rawHandler);
      if (typeof output.on === 'function') {
        output.on('resize', () => sendResize(agent.id));
      }
      return;
    }

    output.write('-- no tty: type lines, .exit to detach --\n');
  }

  function detach() {
    if (!session) return;
    const agentId = session.agentId;
    if (session.raw && rawHandler) {
      input.removeListener('data', rawHandler);
      rawHandler = null;
      input.setRawMode(false);
      input.pause();
    }
    session = null;
    output.write(`\n-- detached from ${agentId} --\n`);
    if (!input.isTTY) return;
    rl.resume();
    rl.prompt();
  }

  function printBatch(id) {
    const summary = registry.batchSummary(id);
    if (summary.length === 0) {
      output.write(`batch ${id}: not found\n`);
      return;
    }
    output.write(`batch ${id}:\n`);
    for (const row of summary) {
      const code = row.exitCode === null ? '-' : String(row.exitCode);
      output.write(`  ${row.agentId}  ${row.state}  exit=${code}  ${String(row.output).trim().split('\n')[0].slice(0, 120)}\n`);
    }
  }

  function showHelp() {
    output.write(
      'commands: list | use <n> | run <n> "<cmd>" | all "<cmd>" | tag <tag> "<cmd>" | batch <id>\n' +
        'directives: .help .exit .reset <n>\n',
    );
  }

  function handleLine(line) {
    if (session && !session.raw) {
      const trimmed = line.trim();
      if (trimmed === '.exit') {
        detach();
        return;
      }
      sendPtyIn(session.agentId, `${line}\r`);
      return;
    }

    const parsed = parseCommand(line);
    switch (parsed.kind) {
      case 'empty':
        return;
      case 'list':
        printList();
        return;
      case 'use': {
        const agent = resolveAgent(parsed.target);
        if (!agent) {
          output.write(`no such agent: ${parsed.target}\n`);
          return;
        }
        enterSession(agent);
        return;
      }
      case 'run': {
        const agent = resolveAgent(parsed.target);
        if (!agent) {
          output.write(`no such agent: ${parsed.target}\n`);
          return;
        }
        const task = registry.createTask({ agentId: agent.id, cmd: parsed.cmd });
        registry.enqueue(agent.id, task);
        registry.pushTask(agent.id, task);
        output.write(`task ${task.id} -> ${agent.id}\n`);
        return;
      }
      case 'all': {
        const ids = registry.listAgents().map((a) => a.id);
        if (ids.length === 0) {
          output.write('no agents\n');
          return;
        }
        const batch = registry.createBatch({ agentIds: ids, cmd: parsed.cmd });
        output.write(`batch ${batch.id} (${ids.length} agents)\n`);
        return;
      }
      case 'tag': {
        const ids = registry
          .listAgents()
          .filter((a) => (a.tags || []).includes(parsed.tag))
          .map((a) => a.id);
        if (ids.length === 0) {
          output.write(`no agents tagged ${parsed.tag}\n`);
          return;
        }
        const batch = registry.createBatch({ agentIds: ids, cmd: parsed.cmd });
        output.write(`batch ${batch.id} (${ids.length} agents)\n`);
        return;
      }
      case 'batch':
        printBatch(Number(parsed.id));
        return;
      case 'directive':
        if (parsed.name === 'exit' || parsed.name === 'quit') {
          close();
          return;
        }
        if (parsed.name === 'help') {
          showHelp();
          return;
        }
        if (parsed.name === 'reset') {
          const agent = resolveAgent((parsed.args || [])[0]);
          if (!agent) {
            output.write('usage: .reset <n>\n');
            return;
          }
          if (isConnected(agent.id)) sendToAgent(agent.id, { type: MSG.PTY_CLOSE });
          output.write(`reset requested for ${agent.id}\n`);
          return;
        }
        showHelp();
        return;
      default:
        output.write(`unknown command: ${parsed.raw}\n`);
    }
  }

  rl.on('line', handleLine);
  rl.on('SIGINT', () => {
    if (session) detach();
  });
  if (input.isTTY) rl.prompt();

  let closed = false;
  function close() {
    if (closed) return;
    closed = true;
    unsubscribe();
    if (session) detach();
    rl.close();
    onExit();
  }

  return { close, detach };
}
