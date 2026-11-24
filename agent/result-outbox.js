export function createOutbox({
  send,
  retryMs = 2000,
  setTimer = setTimeout,
  clearTimer = clearTimeout,
} = {}) {
  const queue = [];
  let flushing = false;
  let retryTimer = null;

  function scheduleRetry() {
    if (retryTimer) return;
    retryTimer = setTimer(() => {
      retryTimer = null;
      flush();
    }, retryMs);
    if (retryTimer.unref) retryTimer.unref();
  }

  async function flush() {
    if (flushing) return;
    if (retryTimer) {
      clearTimer(retryTimer);
      retryTimer = null;
    }
    flushing = true;
    try {
      while (queue.length > 0) {
        try {
          await send(queue[0]);
        } catch {
          scheduleRetry();
          return;
        }
        queue.shift();
      }
    } finally {
      flushing = false;
    }
  }

  function enqueue(item) {
    queue.push(item);
    flush();
  }

  return {
    enqueue,
    flush,
    get size() {
      return queue.length;
    },
  };
}
