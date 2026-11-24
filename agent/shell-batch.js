import { spawn as defaultSpawn } from 'node:child_process';
import crypto from 'node:crypto';

const ENCODING_SETUP =
  '[Console]::OutputEncoding=[Text.Encoding]::UTF8;$OutputEncoding=[Text.Encoding]::UTF8\n';

export function createBatchShell({
  onOutput = () => {},
  timeoutMs = 300000,
  maxOutputBytes = 8 * 1024 * 1024,
  spawn = defaultSpawn,
} = {}) {
  let child = null;
  let pending = null;
  let chain = Promise.resolve();

  function start() {
    const proc = spawn('powershell.exe', ['-NoLogo', '-NoProfile', '-Command', '-'], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    child = proc;
    proc.stdout.setEncoding('utf8');
    proc.stderr.setEncoding('utf8');
    proc.stdout.on('data', (data) => handleData(proc, data));
    proc.stderr.on('data', (data) => handleData(proc, data));
    proc.on('exit', () => {
      if (child === proc) child = null;
      if (pending && pending.proc === proc) {
        const job = pending;
        pending = null;
        clearTimeout(job.timer);
        job.resolve({
          state: 'error',
          exitCode: null,
          output: job.output,
          truncated: job.truncated,
        });
      }
    });
    proc.stdin.write(ENCODING_SETUP);
    return proc;
  }

  function sentinelRegExp(job) {
    return new RegExp(`(?:^|\\n)__DONE_${job.taskId}_${job.nonce}__ ?(-?\\d+)?\\r?\\n`);
  }

  function handleData(proc, text) {
    if (!pending || pending.proc !== proc) {
      onOutput(text);
      return;
    }
    const job = pending;

    if (job.outputBytes < maxOutputBytes) {
      const room = maxOutputBytes - job.outputBytes;
      const take = text.length <= room ? text : text.slice(0, room);
      job.output += take;
      job.outputBytes += Buffer.byteLength(take);
      if (take.length < text.length) job.truncated = true;
    } else {
      job.truncated = true;
    }

    job.scan += text;
    if (job.scan.length > 131072) job.scan = job.scan.slice(-65536);

    const match = job.scan.match(sentinelRegExp(job));
    if (!match) return;

    pending = null;
    clearTimeout(job.timer);
    const exitCode = match[1] === undefined ? 0 : Number(match[1]);
    const cleaned = job.output.replace(sentinelRegExp(job), '');
    job.resolve({
      state: 'done',
      exitCode,
      output: cleaned,
      truncated: job.truncated,
    });
  }

  function run(cmd, taskId) {
    const job = () =>
      new Promise((resolve) => {
        const proc = child || start();
        const nonce = crypto.randomBytes(4).toString('hex');
        const jobState = {
          taskId,
          nonce,
          proc,
          output: '',
          outputBytes: 0,
          truncated: false,
          scan: '',
          timer: null,
          resolve,
        };
        jobState.timer = setTimeout(() => {
          if (pending === jobState) pending = null;
          if (child === proc) child = null;
          try {
            proc.kill();
          } catch {
            /* ignore */
          }
          resolve({
            state: 'timeout',
            exitCode: null,
            output: jobState.output,
            truncated: jobState.truncated,
          });
        }, timeoutMs);
        pending = jobState;
        proc.stdin.write(`${cmd}\n`);
        proc.stdin.write(`Write-Output "__DONE_${taskId}_${nonce}__ $LASTEXITCODE"\n`);
      });
    chain = chain.then(job, job);
    return chain;
  }

  function kill() {
    const proc = child;
    child = null;
    if (pending) {
      const job = pending;
      pending = null;
      clearTimeout(job.timer);
      job.resolve({ state: 'error', exitCode: null, output: job.output, truncated: job.truncated });
    }
    if (proc) {
      try {
        proc.kill();
      } catch {
        /* ignore */
      }
    }
  }

  return { run, kill };
}
