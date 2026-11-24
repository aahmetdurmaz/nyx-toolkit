import { WebSocket } from 'ws';
import { MSG } from '../server/protocol.js';

const WS_OPEN = 1;

export function connectWs({
  server,
  token,
  hello,
  onTask,
  onPtyIn = () => {},
  onPtyResize = () => {},
  onPtyClose = () => {},
  onOpen = () => {},
  onClose = () => {},
  WebSocketImpl = WebSocket,
}) {
  const ws = new WebSocketImpl(server);

  ws.on('open', () => {
    ws.send(JSON.stringify({ type: MSG.HELLO, token, ...hello }));
    onOpen();
  });

  ws.on('message', (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      return;
    }
    if (msg.type === MSG.TASK) onTask({ id: msg.id, cmd: msg.cmd });
    else if (msg.type === MSG.PTY_IN) onPtyIn(msg.data);
    else if (msg.type === MSG.PTY_RESIZE) onPtyResize(msg.cols, msg.rows);
    else if (msg.type === MSG.PTY_CLOSE) onPtyClose();
  });

  ws.on('close', () => onClose());
  ws.on('error', () => {});

  return {
    send(msg) {
      if (ws.readyState === WS_OPEN) ws.send(JSON.stringify(msg));
    },
    close() {
      try {
        ws.close();
      } catch {
        /* ignore */
      }
    },
    get readyState() {
      return ws.readyState;
    },
  };
}
