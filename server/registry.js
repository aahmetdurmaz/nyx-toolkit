const OFFLINE_MS = 45000;

export function createRegistry({ now = () => Date.now() } = {}) {
  const agents = new Map();
  const tasks = new Map();
  const queues = new Map();
  const ptyQueues = new Map();
  const waiters = new Map();
  const batches = new Map();
  const workListeners = new Set();

  let nextTaskId = 1;
  let nextBatchId = 1;

  function queueFor(agentId) {
    let q = queues.get(agentId);
    if (!q) {
      q = [];
      queues.set(agentId, q);
    }
    return q;
  }

  function upsertAgent({ id, host, user, os, tags = [] }) {
    const prev = agents.get(id);
    const agent = {
      id,
      host,
      user,
      os,
      tags,
      transport: prev ? prev.transport : 'unknown',
      lastSeen: now(),
      connected: prev ? prev.connected : false,
    };
    agents.set(id, agent);
    return agent;
  }

  function touchAgent(id) {
    const a = agents.get(id);
    if (!a) return null;
    a.lastSeen = now();
    return a;
  }

  function getAgent(id) {
    return agents.get(id);
  }

  function listAgents() {
    return [...agents.values()];
  }

  function setTransport(id, transport) {
    const a = agents.get(id);
    if (a) a.transport = transport;
    return a;
  }

  function isAgentOffline(id) {
    const a = agents.get(id);
    if (!a) return true;
    return now() - a.lastSeen > OFFLINE_MS;
  }

  function createTask({ agentId, cmd, batchId = null, timeoutMs = 300000 }) {
    const task = {
      id: nextTaskId++,
      agentId,
      cmd,
      batchId,
      state: 'queued',
      createdAt: now(),
      startedAt: null,
      finishedAt: null,
      exitCode: null,
      output: '',
      timeoutMs,
    };
    tasks.set(task.id, task);
    return task;
  }

  function enqueue(agentId, task) {
    queueFor(agentId).push(task);
    return task;
  }

  function take(agentId) {
    const q = queueFor(agentId);
    const task = q.shift();
    if (!task) return null;
    task.state = 'running';
    task.startedAt = now();
    return task;
  }

  function getTask(id) {
    return tasks.get(id);
  }

  function finishTask(id, { state, exitCode = null, output = '' }) {
    const task = tasks.get(id);
    if (!task) return null;
    task.state = state;
    task.exitCode = exitCode;
    task.output = output;
    task.finishedAt = now();
    return task;
  }

  function expireAgentTasks(agentId) {
    let count = 0;
    for (const task of tasks.values()) {
      if (task.agentId === agentId && task.state === 'running') {
        task.state = 'unknown';
        task.finishedAt = now();
        count++;
      }
    }
    return count;
  }

  function queueForPty(agentId) {
    let q = ptyQueues.get(agentId);
    if (!q) {
      q = [];
      ptyQueues.set(agentId, q);
    }
    return q;
  }

  function pushPtyIn(agentId, b64) {
    queueForPty(agentId).push(b64);
    flushWaiter(agentId);
  }

  function takePtyIn(agentId) {
    const q = ptyQueues.get(agentId);
    if (!q || q.length === 0) return [];
    ptyQueues.set(agentId, []);
    return q;
  }

  function collectWork(agentId) {
    const collected = [];
    let t;
    while ((t = take(agentId))) collected.push(t);
    return { tasks: collected, ptyIn: takePtyIn(agentId) };
  }

  function flushWaiter(agentId) {
    const w = waiters.get(agentId);
    if (!w) return;
    waiters.delete(agentId);
    clearTimeout(w.timer);
    w.resolve(collectWork(agentId));
  }

  function pushTask(agentId, task) {
    const q = queueFor(agentId);
    if (task.state === 'queued' && !q.includes(task)) q.push(task);
    flushWaiter(agentId);
    for (const listener of workListeners) listener(agentId);
  }

  function onWork(listener) {
    workListeners.add(listener);
    return () => workListeners.delete(listener);
  }

  function waitForWork(agentId, timeoutMs) {
    const immediate = collectWork(agentId);
    if (immediate.tasks.length > 0 || immediate.ptyIn.length > 0) {
      return Promise.resolve(immediate);
    }
    return new Promise((resolve) => {
      const previous = waiters.get(agentId);
      if (previous) {
        clearTimeout(previous.timer);
        previous.resolve({ tasks: [], ptyIn: [] });
      }
      const timer = setTimeout(() => {
        waiters.delete(agentId);
        resolve({ tasks: [], ptyIn: [] });
      }, timeoutMs);
      waiters.set(agentId, { resolve, timer });
    });
  }

  function createBatch({ agentIds, cmd, timeoutMs = 300000 }) {
    const batch = { id: nextBatchId++, agentIds: [...agentIds], taskIds: [] };
    for (const agentId of agentIds) {
      const task = createTask({ agentId, cmd, batchId: batch.id, timeoutMs });
      batch.taskIds.push(task.id);
      enqueue(agentId, task);
      pushTask(agentId, task);
    }
    batches.set(batch.id, batch);
    return { id: batch.id, taskIds: [...batch.taskIds] };
  }

  function getBatch(id) {
    return batches.get(id);
  }

  function batchSummary(id) {
    const batch = batches.get(id);
    if (!batch) return [];
    return batch.taskIds.map((taskId) => {
      const task = tasks.get(taskId);
      return {
        agentId: task.agentId,
        state: task.state,
        exitCode: task.exitCode,
        output: task.output,
      };
    });
  }

  return {
    upsertAgent,
    touchAgent,
    getAgent,
    listAgents,
    setTransport,
    isAgentOffline,
    createTask,
    enqueue,
    take,
    getTask,
    finishTask,
    expireAgentTasks,
    pushPtyIn,
    takePtyIn,
    pushTask,
    onWork,
    waitForWork,
    createBatch,
    getBatch,
    batchSummary,
  };
}
