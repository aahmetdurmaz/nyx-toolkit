const OFFLINE_MS = 45000;

export function createRegistry({ now = () => Date.now() } = {}) {
  const agents = new Map();
  const tasks = new Map();
  const queues = new Map();

  let nextTaskId = 1;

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
  };
}
