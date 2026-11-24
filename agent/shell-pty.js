import pty from 'node-pty';

export function createPtyShell({ cols = 120, rows = 30, onData = () => {}, onExit = () => {} } = {}) {
  const proc = pty.spawn('powershell.exe', ['-NoLogo', '-NoProfile'], {
    name: 'xterm-256color',
    cols,
    rows,
    useConpty: true,
  });

  proc.onData((data) => onData(data));
  proc.onExit((event) => onExit(event));

  return {
    pid: proc.pid,
    write(data) {
      proc.write(data);
    },
    resize(nextCols, nextRows) {
      proc.resize(nextCols, nextRows);
    },
    kill() {
      try {
        proc.kill();
      } catch {
        /* ignore */
      }
    },
  };
}
