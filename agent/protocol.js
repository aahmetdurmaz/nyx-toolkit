export const MSG = Object.freeze({
  HELLO: 'hello',
  TASK: 'task',
  OUT: 'out',
  DONE: 'done',
  PTY_OPEN: 'pty-open',
  PTY_IN: 'pty-in',
  PTY_OUT: 'pty-out',
  PTY_RESIZE: 'pty-resize',
  PTY_CLOSE: 'pty-close',
  PING: 'ping',
  PONG: 'pong',
});

const TYPES = new Set(Object.values(MSG));

function isNonEmptyString(v) {
  return typeof v === 'string' && v.length > 0;
}

function isBase64(v) {
  if (typeof v !== 'string' || v.length === 0) return false;
  try {
    return Buffer.from(v, 'base64').toString('base64') === v;
  } catch {
    return false;
  }
}

function isPositiveInt(v) {
  return Number.isInteger(v) && v > 0;
}

export function validate(msg) {
  if (msg === null || typeof msg !== 'object' || Array.isArray(msg)) {
    return { ok: false, reason: 'not-object' };
  }
  if (!TYPES.has(msg.type)) {
    return { ok: false, reason: 'unknown-type' };
  }

  switch (msg.type) {
    case MSG.HELLO:
      if (!isNonEmptyString(msg.token)) return { ok: false, reason: 'token-required' };
      if (!isNonEmptyString(msg.id)) return { ok: false, reason: 'id-required' };
      return { ok: true };
    case MSG.TASK:
      if (!Number.isInteger(msg.id)) return { ok: false, reason: 'id-required' };
      if (typeof msg.cmd !== 'string') return { ok: false, reason: 'cmd-required' };
      return { ok: true };
    case MSG.PTY_IN:
    case MSG.PTY_OUT:
      if (!isBase64(msg.data)) return { ok: false, reason: 'data-required' };
      return { ok: true };
    case MSG.PTY_RESIZE:
      if (!isPositiveInt(msg.cols)) return { ok: false, reason: 'cols-required' };
      if (!isPositiveInt(msg.rows)) return { ok: false, reason: 'rows-required' };
      return { ok: true };
    default:
      return { ok: true };
  }
}
