# Poll Varsayılan Taşıma Uygulama Planı

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 10 bin agent ölçeğinde varsayılan taşımayı WebSocket'ten kısa poll'a çevirmek; sunucunun agent'lara zaman dilimi atayıp her poll cevabında `nextMs` döndürmesi, WS'in yalnızca operatör talebiyle (attach) açılması.

**Architecture:** Zamanlama kararı sunucuda: agent kimliğinden deterministik bir faz (`nyx-registry::poll`) türetilir, her poll cevabı `nextMs` taşır. Agent yalnızca uyar. WS, mevcut `RECONFIGURE` çerçevesiyle geçici olarak açılır (provision kaydı değişmez) ve TTL/detach ile poll'a dönülür.

**Tech Stack:** Rust 2021 workspace (`rust/crates/*`), axum, tokio, serde_json, rusqlite (broker), reqwest (agent/load tool). Yeni dış bağımlılık yok.

**Spec:** `docs/superpowers/specs/2026-11-30-poll-default-design.md`

## Global Constraints

- Komutlar `rust/` dizininden çalıştırılır; test: `cargo test -p <crate>`, biçim: `cargo fmt`, lint: `cargo clippy --workspace`.
- Mevcut crate'lerde yeni dış bağımlılık yok. Yeni crate yalnızca Task 13'te, mevcut sürümlerle (`tokio`, `reqwest 0.12`, `serde_json`).
- Varsayılanlar birebir: `interval_secs = 5`, `sections = 5`, `jitter_ms = 250`, `min_next_ms = 200`, `drain_ms = 750`, `max_rps = 5000`, `attach_ttl_secs = 300`, `attach_max_secs = 7200`; offline eşiği `max(45_000, interval_ms * 6)`.
- Config anahtarları snake_case, CLI bayrakları kebab-case (`--poll-interval` vb.).
- Türkçe kullanıcı metinleri ve mevcut doküman dili korunur.
- Poll sıcak yolunda disk yazımı yok; yalnızca bellek içi registry ve broker negatif önbelleği.
- Eski agent uyumu: `GET /poll` ve `POST /heartbeat` çalışmaya devam eder.

## Review Focus

- **Eski poll agent (nextMs bilmez, beklemesiz):** sayaçlı aralık zorlaması olmazsa sunucu saniyede binlerce istekle boğulur (Task 2 + Task 4 testleri).
- **Bilinmeyen agent, gövdesiz `GET /poll`:** boş satır kaydı veya 500 üretmemeli; kayıt yalnızca POST gövdesiyle (Task 5, `poll_contract` testi).
- **Attach sırasında sunucu çökmesi:** agent WS'te kalır; yeniden bağlanınca poll'a uzlaştırılmalı (Task 9 testi).
- **`interval_secs` büyütülünce offline yanlış pozitifi:** eşik intervaldan türetilmeli (Task 3 testi).
- **İki admin, tek agent:** biri ayrıldığında diğerinin oturumu kesilmemeli (Task 10 testi).
- **Bozuk `nextMs` (0 veya absürt büyük):** agent clamp'lemeli, hot-loop veya yıllarca uyku olmamalı (Task 8 testi).

---

### Task 1: Deterministik poll fazı (nyx-registry)

**Files:**
- Create: `rust/crates/nyx-registry/src/poll.rs`
- Modify: `rust/crates/nyx-registry/src/lib.rs` (modül kaydı)

**Interfaces:**
- Consumes: yok.
- Produces:
  - `pub struct Plan { pub section: u32, pub phase_ms: u64 }` (Copy, Debug, PartialEq, Eq)
  - `pub fn plan_for(agent_id: &str, interval_ms: u64, sections: u32) -> Plan`
  - `pub fn next_ms(plan: Plan, now_ms: u64, interval_ms: u64, min_next_ms: u64) -> u64`
  - `pub fn jitter_ms(agent_id: &str, spread_ms: u64) -> i64`

- [ ] **Step 1: Testleri yaz**

`poll.rs` sonuna:

```rust
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ten_thousand_agents_spread_across_sections() {
        let (interval_ms, sections) = (5_000u64, 5u32);
        let mut counts = [0usize; 5];
        for n in 0..10_000 {
            let plan = plan_for(&format!("agent-{n}"), interval_ms, sections);
            counts[plan.section as usize] += 1;
        }
        let min = *counts.iter().min().unwrap();
        let max = *counts.iter().max().unwrap();
        assert!(max - min <= 500, "uneven sections: {counts:?}");
    }

    #[test]
    fn phase_lands_inside_its_section() {
        let (interval_ms, sections) = (5_000u64, 5u32);
        let width = interval_ms / sections as u64;
        for n in 0..1_000 {
            let plan = plan_for(&format!("n{n}"), interval_ms, sections);
            assert!(plan.phase_ms >= plan.section as u64 * width);
            assert!(plan.phase_ms < (plan.section as u64 + 1) * width);
        }
    }

    #[test]
    fn next_is_in_range_and_wraps() {
        let plan = plan_for("a1", 5_000, 5);
        for now in (0..10_000u64).step_by(37) {
            let next = next_ms(plan, now, 5_000, 200);
            assert!((200..=5_000).contains(&next), "now={now} next={next}");
        }
        assert_eq!(next_ms(plan, plan.phase_ms, 5_000, 200), 5_000);
    }

    #[test]
    fn plan_is_stable_for_the_same_id() {
        assert_eq!(plan_for("a1", 5_000, 5), plan_for("a1", 5_000, 5));
    }

    #[test]
    fn jitter_stays_inside_the_spread() {
        for n in 0..1_000 {
            let j = jitter_ms(&format!("a{n}"), 250);
            assert!((-250..=250).contains(&j));
        }
    }
}
```

- [ ] **Step 2: Testin derlenip başarısız olduğunu doğrula**

Run: `cargo test -p nyx-registry poll::`
Expected: FAIL — `plan_for`, `next_ms`, `jitter_ms` tanımsız.

- [ ] **Step 3: Uygula**

FNV-1a 64 (süreçten bağımsız, yeniden başlatmada aynı sonuç) iki farklı seed ile:

```rust
fn fnv1a(bytes: &[u8], seed: u64) -> u64 {
    let mut hash = seed;
    for byte in bytes {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100_0000_01b3);
    }
    hash
}

pub fn plan_for(agent_id: &str, interval_ms: u64, sections: u32) -> Plan {
    let interval_ms = interval_ms.max(1);
    let sections = sections.max(1);
    let width = (interval_ms / sections as u64).max(1);
    let h = fnv1a(agent_id.as_bytes(), 0xcbf2_9ce4_8422_2325);
    let section = (h % sections as u64) as u32;
    let h2 = fnv1a(agent_id.as_bytes(), 0x8422_2325_cbf2_9ce4);
    Plan { section, phase_ms: section as u64 * width + h2 % width }
}

pub fn next_ms(plan: Plan, now_ms: u64, interval_ms: u64, min_next_ms: u64) -> u64 {
    let interval_ms = interval_ms.max(1);
    let off = now_ms % interval_ms;
    let mut delta = (plan.phase_ms + interval_ms - off) % interval_ms;
    if delta < min_next_ms {
        delta = interval_ms;
    }
    delta.min(interval_ms)
}

pub fn jitter_ms(agent_id: &str, spread_ms: u64) -> i64 {
    if spread_ms == 0 {
        return 0;
    }
    let span = spread_ms * 2 + 1;
    (fnv1a(agent_id.as_bytes(), 0x9ce4_8422_2325_cbf2) % span) as i64 - spread_ms as i64
}
```

`lib.rs` başına `pub mod poll;` ekle. `min_next_ms` intervaldan büyükse clamp zaten `interval` döndürür.

- [ ] **Step 4: Testleri geçir**

Run: `cargo test -p nyx-registry poll::`
Expected: 5 test PASS.

- [ ] **Step 5: Commit**

```bash
git add rust/crates/nyx-registry/src/poll.rs rust/crates/nyx-registry/src/lib.rs
git commit -m "feat: deterministic poll phase and next-poll math"
```

---

### Task 2: Registry poll talebi ve offline eşiği

**Files:**
- Modify: `rust/crates/nyx-registry/src/lib.rs`

**Interfaces:**
- Consumes: `poll::{plan_for, next_ms}` (Task 1).
- Produces:
  - `pub fn claim_poll(&self, agent_id: &str, min_gap_ms: u64) -> u64` — cevabı bekletmesi gereken ms; ledger'ı ilerletir.
  - `pub fn schedule(&self, agent_id: &str, interval_ms: u64, sections: u32, min_next_ms: u64) -> (u64, u32)` — `(next_ms, section)`.
  - `pub fn set_offline_after(&self, ms: u64)`.
  - `pub fn collect_work(&self, agent_id: &str) -> Work` (görünürlük `pub`'a çekilir).

- [ ] **Step 1: Testleri yaz**

`lib.rs` test modülüne:

```rust
#[test]
fn second_poll_is_held_for_the_minimum_gap() {
    let registry = Registry::new();
    assert_eq!(registry.claim_poll("a1", 200), 0);
    let wait = registry.claim_poll("a1", 200);
    assert!((150..=200).contains(&wait), "wait={wait}");
}

#[test]
fn schedule_spreads_agents_and_respects_minimum() {
    let registry = Registry::new();
    let mut sections = std::collections::HashSet::new();
    for n in 0..1_000 {
        let (next, section) = registry.schedule(&format!("a{n}"), 5_000, 5, 200);
        assert!((200..=5_000).contains(&next));
        sections.insert(section);
    }
    assert_eq!(sections.len(), 5);
}

#[test]
fn offline_threshold_follows_the_configured_interval() {
    let clock = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let registry = Registry::with_clock({
        let clock = clock.clone();
        Arc::new(move || clock.load(std::sync::atomic::Ordering::SeqCst))
    });
    registry.set_offline_after(90_000);
    registry.upsert_agent(Agent {
        id: "a1".into(), host: String::new(), user: String::new(), os: String::new(),
        tags: vec![], transport: Transport::Poll, last_seen: 0, last_beacon: 0, connected: false,
    });
    clock.store(60_000, std::sync::atomic::Ordering::SeqCst);
    assert!(!registry.is_agent_offline("a1"));
    clock.store(120_000, std::sync::atomic::Ordering::SeqCst);
    assert!(registry.is_agent_offline("a1"));
}
```

- [ ] **Step 2: Başarısız olduğunu doğrula**

Run: `cargo test -p nyx-registry`
Expected: FAIL — metotlar tanımsız.

- [ ] **Step 3: Uygula**

- `Inner`'a `poll_last: HashMap<String, u64>` ve `offline_after: u64` alanları ekle (`offline_after` başlangıç değeri `OFFLINE_MS`).
- `Registry { inner, now, work_tx }` içinde `offline_after`'ı `Inner`'da tut.
- `claim_poll`: mantıksal zaman defteri —

```rust
pub fn claim_poll(&self, agent_id: &str, min_gap_ms: u64) -> u64 {
    let now = self.now();
    let mut inner = self.lock();
    let last = inner.poll_last.get(agent_id).copied().unwrap_or(0);
    let at = now.max(last.saturating_add(min_gap_ms));
    inner.poll_last.insert(agent_id.to_string(), at);
    at - now
}
```

- `schedule`: `let plan = poll::plan_for(agent_id, interval_ms, sections); (poll::next_ms(plan, self.now(), interval_ms, min_next_ms), plan.section)`.
- `set_offline_after(&self, ms: u64)`: `self.lock().offline_after = ms.max(OFFLINE_MS);`
- `is_agent_offline` ve beacon tazelik kontrolünde `OFFLINE_MS` yerine `inner.offline_after` kullan.
- `collect_work` imzasını `pub fn` yap.

- [ ] **Step 4: Testleri geçir**

Run: `cargo test -p nyx-registry`
Expected: hepsi PASS.

- [ ] **Step 5: Commit**

```bash
git add rust/crates/nyx-registry/src/lib.rs
git commit -m "feat: registry poll claims, schedule and configurable offline threshold"
```

---

### Task 3: `[poll]` config bölümü, CLI ve yeni varsayılanlar

**Files:**
- Modify: `rust/crates/nyx-server/src/config.rs`
- Modify: `rust/crates/nyx-server/src/run.rs`
- Modify: `nyx.example.toml`

**Interfaces:**
- Consumes: `nyx_registry::Registry::set_offline_after` (Task 2).
- Produces:
  - `pub struct PollSection` (Clone, Debug, Deserialize) alanları: `interval_secs: u64`, `sections: u32`, `jitter_ms: u64`, `min_next_ms: u64`, `drain_ms: u64`, `max_rps: u32`, `attach_ttl_secs: u64`, `attach_max_secs: u64`.
  - `impl PollSection { pub fn interval_ms(&self) -> u64; pub fn offline_after_ms(&self) -> u64 }`
  - `FileConfig.poll: PollSection`; `Server::default().default_transport == "poll"`.
  - `run::Settings.poll: PollSection`.

- [ ] **Step 1: Testleri yaz**

`config.rs` test modülüne:

```rust
#[test]
fn poll_section_fills_missing_values() {
    let file: FileConfig = toml::from_str("[poll]\ninterval_secs = 10\n").unwrap();
    assert_eq!(file.poll.interval_secs, 10);
    assert_eq!(file.poll.sections, 5);
    assert_eq!(file.poll.interval_ms(), 10_000);
    assert_eq!(file.poll.offline_after_ms(), 60_000);
}

#[test]
fn offline_threshold_has_a_floor() {
    assert_eq!(PollSection::default().offline_after_ms(), 45_000);
}

#[test]
fn default_transport_is_poll() {
    assert_eq!(Server::default().default_transport, "poll");
}
```

- [ ] **Step 2: Başarısız olduğunu doğrula**

Run: `cargo test -p nyx-server config::`
Expected: FAIL — `PollSection` tanımsız.

- [ ] **Step 3: Uygula**

- `PollSection` + `impl Default` (yukarıdaki değerler) + `offline_after_ms = interval_ms().saturating_mul(6).max(45_000)`.
- `FileConfig`'e `pub poll: PollSection` ekle.
- `Server::default()` içinde `default_transport: "poll"`.
- `run.rs`: `struct Settings`'e `poll: PollSection`; `RunArgs`'a `--poll-interval`, `--poll-sections`, `--poll-min-next-ms`, `--poll-drain-ms`, `--poll-max-rps`, `--poll-attach-ttl`, `--poll-attach-max`; birleştirme CLI > dosya > varsayılan.
- Agent'a taşıma verilirken kullanılan `settings.default_transport` zaten mevcut; başka yer değişmez.
- Sunucu kurulumunda (gateway/state oluşturulduktan sonra) `state.registry.set_offline_after(settings.poll.offline_after_ms());`
- `nyx.example.toml`'a `[poll]` bloğunu ve `default_transport = "poll"` yorumunu ekle.

- [ ] **Step 4: Testleri geçir**

Run: `cargo test -p nyx-server config::`
Expected: 3 test PASS. Ardından `cargo build -p nyx-server` hatasız.

- [ ] **Step 5: Commit**

```bash
git add rust/crates/nyx-server/src/config.rs rust/crates/nyx-server/src/run.rs nyx.example.toml
git commit -m "feat: poll config section, CLI flags and poll default transport"
```

---

### Task 4: Kısa poll handler — nextMs, section, drain, emniyet valfi

**Files:**
- Create: `rust/crates/nyx-server/src/pollplan.rs`
- Modify: `rust/crates/nyx-server/src/lib.rs` (AppState, `/poll` handler, router, `POLL_HOLD` kaldırma)
- Modify: `rust/crates/nyx-server/src/run.rs` (`state.poll`, `state.http_port` doldurma)

**Interfaces:**
- Consumes: `Registry::{claim_poll, schedule, collect_work}` (Task 2), `PollSection` (Task 3).
- Produces:
  - `pub fn reply_next(schedule: u64, had_work: bool, agent_id: &str, settings: &PollSection, rps: u32) -> u64`
  - AppState alanları: `pub poll: Mutex<PollSection>`, `pub poll_window: Mutex<(u64, u32)>`, `pub http_port: AtomicU16`.
  - `async fn poll(State<Arc<AppState>>, Query<PollQuery>, ConnectInfo<SocketAddr>, body: Bytes) -> Response` — `GET` ve `POST` aynı handler.

- [ ] **Step 1: `reply_next` testlerini yaz**

`pollplan.rs`:

```rust
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PollSection;

    #[test]
    fn work_pending_drains_within_drain_window() {
        let settings = PollSection::default();
        let next = reply_next(4_800, true, "a1", &settings, 10);
        assert!((500..=1_000).contains(&next), "next={next}");
    }

    #[test]
    fn idle_agents_keep_their_schedule() {
        let settings = PollSection::default();
        assert_eq!(reply_next(4_800, false, "a1", &settings, 10), 4_800);
    }

    #[test]
    fn overload_stretches_but_caps_at_four_intervals() {
        let settings = PollSection::default();
        let next = reply_next(4_000, false, "a1", &settings, 9_999);
        assert_eq!(next, 16_000);
    }
}
```

- [ ] **Step 2: Başarısız olduğunu doğrula**

Run: `cargo test -p nyx-server pollplan::`
Expected: FAIL — modül yok.

- [ ] **Step 3: Uygula**

```rust
pub fn reply_next(schedule: u64, had_work: bool, agent_id: &str, settings: &PollSection, rps: u32) -> u64 {
    let mut next = schedule;
    if had_work {
        let jitter = nyx_registry::poll::jitter_ms(agent_id, settings.jitter_ms);
        let drain = settings.drain_ms as i64 + jitter;
        next = next.min(drain.max(settings.min_next_ms as i64) as u64);
    }
    if rps > settings.max_rps {
        next = (next * 4).min(settings.interval_ms() * 4);
    }
    next
}
```

`lib.rs`:
- `pub mod pollplan;`
- AppState'e alanlar; `with_downloads` içinde `poll: Mutex::new(PollSection::default())`, `poll_window: Mutex::new((0, 0))`, `http_port: AtomicU16::new(0)`. `run.rs`'te state kurulduktan sonra `*state.poll.lock().expect("poll") = settings.poll.clone();` ve dinlenen HTTP portu için `state.http_port.store(port, Ordering::SeqCst);`.
- Router: `.route("/poll", get(poll).post(poll))`.
- `POLL_HOLD` sabitini ve kullanımını sil.
- Handler gövdesi (kayıt ve broker çağrıları Task 5/6'da tamamlanır; burada `collect_work` + `pending` mevcut API ile):

```rust
async fn poll(
    State(state): State<Arc<AppState>>,
    Query(query): Query<PollQuery>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    let Some(agent) = query.agent else { return bad_request("agent-required"); };
    let settings = state.poll.lock().expect("poll settings").clone();
    state.agent_ips.lock().expect("agent ips")
        .insert(agent.clone(), peer.ip().to_string());
    state.registry.touch_agent(&agent);
    let wait = state.registry.claim_poll(&agent, settings.min_next_ms);
    if wait > 0 {
        tokio::time::sleep(Duration::from_millis(wait.min(settings.interval_ms()))).await;
    }
    let work = state.registry.collect_work(&agent);
    let tasks: Vec<Value> = work.tasks.iter().filter_map(|id| state.registry.get_task(*id))
        .map(|task| json!({ "id": task.id, "cmd": task.cmd })).collect();
    let control: Vec<Value> = work.control.iter()
        .filter_map(|frame| serde_json::from_str::<Value>(frame).ok()).collect();
    let messages: Vec<Value> = state.broker.pending(&agent, 16).iter()
        .map(nyx_broker::Message::to_frame).collect();
    let (schedule, section) = state.registry.schedule(
        &agent, settings.interval_ms(), settings.sections, settings.min_next_ms);
    let rps = poll_tick(&state);
    let next = pollplan::reply_next(schedule, !work.is_empty(), &agent, &settings, rps);
    Json(json!({
        "tasks": tasks, "ptyIn": work.pty_in, "control": control,
        "messages": messages, "nextMs": next, "section": section,
    })).into_response()
}

fn poll_tick(state: &Arc<AppState>) -> u32 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let mut window = state.poll_window.lock().expect("poll window");
    if window.0 != now { *window = (now, 0); }
    window.1 += 1;
    window.1
}
```

Not: `body` şimdilik okunmadan bırakılır; Task 5'te kullanılır.

- [ ] **Step 4: Testleri geçir**

Run: `cargo test -p nyx-server pollplan:: && cargo build -p nyx-server`
Expected: PASS, derleme temiz.

- [ ] **Step 5: Commit**

```bash
git add rust/crates/nyx-server/src/pollplan.rs rust/crates/nyx-server/src/lib.rs
git commit -m "feat: short poll handler with server-assigned nextMs and load valve"
```

---

### Task 5: Poll kaydı — POST gövdesiyle hello

**Files:**
- Modify: `rust/crates/nyx-server/src/lib.rs`

**Interfaces:**
- Consumes: `/poll` handler (Task 4).
- Produces: `fn register_poll_agent(state: &Arc<AppState>, agent_id: &str, value: &Value)` — bilinmeyen agent'ı upsert eder, `Transport::Poll` işaretler, `register_messages` çağırır.

- [ ] **Step 1: Sözleşme testini yaz**

`nyx-parity`'de `tests/poll_contract.rs` (sunucuyu `--token t` ile başlat; ham `std::net::TcpStream` ile HTTP yaz — parity'de HTTP istemcisi yok):

```rust
#[test]
fn unknown_agent_without_body_gets_an_empty_reply_and_is_not_registered() {
    // GET /poll?agent=ghost  Authorization: Bearer t
    // → 200, tasks boş, nextMs var
    // ardından GET /api/agents (veya nyx-admin list) → "ghost" yok
}

#[test]
fn post_hello_registers_the_agent() {
    // POST /poll?agent=a1  gövde: {"host":"h","user":"u","os":"linux","tags":[]}
    // → 200; /api/agents içinde a1, transport "poll"
}
```

- [ ] **Step 2: Başarısız olduğunu doğrula**

Run: `cargo test -p nyx-parity --test poll_contract`
Expected: FAIL — POST kaydı yok (a1 listede görünmüyor), ghost 200 dönse de bu hâlihazırda doğru olabilir; ilk test kayıt olmadığını doğrular.

- [ ] **Step 3: Uygula**

- `heartbeat` içindeki upsert bloğunu `register_poll_agent` fonksiyonuna taşı (davranış aynı: `effective_tags`, upsert, `set_transport(Poll)`, `register_messages`). `heartbeat` bunu yalnızca `get_agent` `None` iken çağırsın, sonra `touch_agent` + `set_transport`.
- `/poll` handler'ında gövde boş değilse JSON parse et; `state.registry.get_agent(&agent).is_none()` ise `register_poll_agent(&state, &agent, &hello)` çağır. Gövde bozuk/boşsa kayıt yapma (yalnızca bilinen agent'a cevap).
- Gövdedeki `agent` alanı yoksa query'deki id kullanılır.

- [ ] **Step 4: Doğrula**

Run: `cargo test -p nyx-parity --test poll_contract`
Expected: PASS. Ayrıca `cargo test -p nyx-parity --test mixed_transports` (eski heartbeat yolu) hâlâ PASS.

- [ ] **Step 5: Commit**

```bash
git add rust/crates/nyx-server/src/lib.rs rust/crates/nyx-parity/tests/poll_contract.rs
git commit -m "feat: register poll agents from the poll hello body"
```

---

### Task 6: Broker "bekleyen yok" negatif önbelleği

**Files:**
- Modify: `rust/crates/nyx-broker/src/lib.rs`
- Modify: `rust/crates/nyx-server/src/lib.rs` (poll handler `pending_fast` kullanır)

**Interfaces:**
- Consumes: yok.
- Produces: `pub fn pending_fast(&self, agent: &str, limit: usize) -> Vec<Message>` — boş olduğu bilinen agent için SQL'e gitmez.

- [ ] **Step 1: Testi yaz**

`nyx-broker` test modülüne (mevcut test yardımcılarını kullan; geçici dosya yolu için diğer testlerdeki deseni izle):

```rust
#[test]
fn empty_cache_skips_sql_and_publish_invalidates_it() {
    let broker = test_broker();
    broker.subscribe("a1", "ops").unwrap();
    assert!(broker.pending_fast("a1", 16).is_empty());
    assert!(broker.is_cached_empty("a1"));
    broker.publish("ops", "{}").unwrap();
    assert!(!broker.is_cached_empty("a1"));
    assert_eq!(broker.pending_fast("a1", 16).len(), 1);
}
```

`is_cached_empty` yalnızca testte görünür olacaksa `#[cfg(test)]` altında `pub(crate)`; üretimde gerekmez.

- [ ] **Step 2: Başarısız olduğunu doğrula**

Run: `cargo test -p nyx-broker`
Expected: FAIL — `pending_fast` yok.

- [ ] **Step 3: Uygula**

- `Broker`'a `empty: Mutex<HashSet<String>>` ekle.
- `pending_fast`: `if self.empty.lock().contains(agent) { return Vec::new(); }` → `let rows = self.pending(agent, limit); if rows.is_empty() { insert(agent) } rows`.
- `publish`: elde edilen subscriber listesinden her biri için `empty.remove(subscriber)`.
- `ack` ve `subscribe`: ilgili agent'ı `empty`'den çıkar.
- Server poll handler'ında `pending` → `pending_fast`.

- [ ] **Step 4: Testleri geçir**

Run: `cargo test -p nyx-broker && cargo test -p nyx-parity --test broker`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add rust/crates/nyx-broker/src/lib.rs rust/crates/nyx-server/src/lib.rs
git commit -m "perf: cache empty broker inboxes so idle polls skip sqlite"
```

---

### Task 7: Varsayılan taşıma poll (provisioning + agent)

**Files:**
- Modify: `rust/crates/nyx-server/src/provision.rs`
- Modify: `rust/crates/nyx-agent/src/lib.rs`
- Modify: `rust/crates/nyx-server/src/gateway.rs` (yalnızca test beklentileri)

**Interfaces:**
- Consumes: `Server::default_transport` (Task 3).
- Produces: `build_config` düşüş zinciri `poll` üretir; agent'ta `--transport` boşsa `poll`.

- [ ] **Step 1: Testleri güncelle/yaz**

`provision.rs` testlerinde varsayılan beklentileri `ws` → `poll` yap (ör. `default_transport: "ws"` geçen testi `"poll"` yap; servis edilemeyen taşımanın `poll`'a düştüğünü doğrula). Agent tarafında:

```rust
#[test]
fn poll_needs_only_an_http_endpoint() {
    let mut hello = serde_json::json!({});
    let config = serde_json::json!({
        "transport": "poll",
        "httpUrl": "http://127.0.0.1:8080",
    });
    let resolved = resolved_from_config(&config, &mut hello).expect("poll config");
    assert_eq!(resolved.transport, "poll");
    assert!(resolved.force_poll);
}
```

- [ ] **Step 2: Başarısız olduğunu doğrula**

Run: `cargo test -p nyx-server provision:: && cargo test -p nyx-agent poll_needs_only`
Expected: FAIL — poll yalnızca httpUrl ile reddediliyor.

- [ ] **Step 3: Uygula**

- `provision::build_config`: dört düşüş noktasında `"ws"` → `"poll"`; bilinmeyen/boş taşımada önce `endpoints.default_transport`, o da geçersizse `"poll"`.
- `resolved_from_args`: boş `--transport` → `inferred_mail.unwrap_or("poll")`; dns bayrağı önceliği aynı.
- `resolved_from_config`: `unwrap_or("poll")`; endpoint kontrolü: `poll`/`ws` için `http_url` (ve `ws` için `ws_url`) yeterli — dns/mail dışında `ws_url.is_empty()` yerine `http_url.is_empty()` kontrolü (ws için ayrıca ws_url gerekir).
- `provision_loop`'un döndürdüğü config'te `transport` alanı yoksa varsayılan `poll`.

- [ ] **Step 4: Testleri geçir**

Run: `cargo test -p nyx-server provision:: && cargo test -p nyx-agent`
Expected: PASS (gerekirse agent test dosyalarındaki ws beklentileri poll'a güncellenir).

- [ ] **Step 5: Commit**

```bash
git add rust/crates/nyx-server/src/provision.rs rust/crates/nyx-server/src/gateway.rs rust/crates/nyx-agent/src/lib.rs
git commit -m "feat: poll is the default transport for agents and provisioning"
```

---

### Task 8: Agent poll döngüsü — nextMs temposu, kayıt, messages, heartbeat kaldırma

**Files:**
- Modify: `rust/crates/nyx-agent/src/lib.rs`

**Interfaces:**
- Consumes: sunucunun `nextMs`/`messages` cevabı (Task 4/5/6).
- Produces: `fn poll_delay(next_ms: Option<u64>, stealth: bool, min_ms: u64, max_ms: u64) -> Duration`.

- [ ] **Step 1: Testleri yaz**

```rust
#[test]
fn poll_delay_clamps_and_defaults() {
    assert_eq!(poll_delay(None, false, 200, 3_600_000), Duration::ZERO);
    assert_eq!(poll_delay(Some(0), false, 200, 3_600_000), Duration::from_millis(200));
    assert_eq!(poll_delay(Some(u64::MAX), false, 200, 3_600_000), Duration::from_millis(3_600_000));
    assert_eq!(poll_delay(Some(5_000), false, 200, 3_600_000), Duration::from_millis(5_000));
}

#[test]
fn stealth_delay_expands_between_one_and_four_times() {
    for _ in 0..200 {
        let delay = poll_delay(Some(5_000), true, 200, 3_600_000).as_millis() as u64;
        assert!((5_000..20_000).contains(&delay), "delay={delay}");
    }
}
```

- [ ] **Step 2: Başarısız olduğunu doğrula**

Run: `cargo test -p nyx-agent poll_delay`
Expected: FAIL — tanımsız.

- [ ] **Step 3: Uygula**

`poll_delay`:

```rust
fn poll_delay(next_ms: Option<u64>, stealth: bool, min_ms: u64, max_ms: u64) -> Duration {
    let Some(next) = next_ms else { return Duration::ZERO };
    let next = next.clamp(min_ms, max_ms);
    if !stealth {
        return Duration::from_millis(next);
    }
    let extra = rand::random::<u64>() % (next * 3).max(1);
    Duration::from_millis(next + extra)
}
```

`start_poll` değişiklikleri:
- Heartbeat görevi (`tokio::spawn` bloğu) silinir; `/heartbeat` endpoint'i sunucuda kalır.
- Döngü: ilk istek `client.post(format!("{base}/poll?agent=...")).json(&hello)` (hello: `agent`, `host`, `user`, `os`, `tags`, `machineid`); sonrakiler `GET`.
- Cevaptan `nextMs` okunur, `messages` dizisi `route_incoming`'e verilir.
- Uyku: `tokio::select!` ile `sleep(poll_delay(...))` ve `poll_cancel` bayrağını 250 ms'de bir kontrol eden yardımcı (`async fn poll_sleep(cancel: Arc<AtomicBool>, d: Duration)`).
- Hata/bağlantı sorununda üstel geri çekilme: 1 sn'den başlayıp 2×, 60 sn'te cap, `rand` ile ±250 ms jitter.
- Stealth: `let stealth = rt.beacons.lock().map(|b| b.iter().any(|s| s.stealth())).unwrap_or(false);` her turda.
- AppState `nextMs` yoksa (eski sunucu) uyku 0 — eski sunucu zaten 25 sn tutuyor.

- [ ] **Step 4: Testleri geçir**

Run: `cargo test -p nyx-agent && cargo test -p nyx-parity --test mixed_transports`
Expected: PASS; poll1 heartbeat olmadan da online.

- [ ] **Step 5: Commit**

```bash
git add rust/crates/nyx-agent/src/lib.rs
git commit -m "feat: agent follows server-paced poll cadence and drops periodic heartbeat"
```

---

### Task 9: Sunucu tarafı attach durum makinesi

**Files:**
- Create: `rust/crates/nyx-server/src/attach.rs`
- Modify: `rust/crates/nyx-server/src/lib.rs` (AppState alanı, `pub mod attach;`)
- Modify: `rust/crates/nyx-server/src/run.rs` (TTL süpürme görevi, `http_port` doldurma)
- Modify: `rust/crates/nyx-server/src/ws.rs` (hello sonrası uzlaştırma)

**Interfaces:**
- Consumes: `ProvisionStore::get`, `AppState::{agent_ips, poll, registry}`.
- Produces:
  - `pub struct Entry { pub refs: usize, pub started_ms: u64, pub last_ms: u64 }`
  - `pub fn begin(state: &Arc<AppState>, agent: &str) -> Result<bool, String>` (`Ok(true)` = zaten WS'te)
  - `pub fn touch(state: &Arc<AppState>, agent: &str)`
  - `pub fn leave(state: &Arc<AppState>, agent: &str)`
  - `pub fn sweep(state: &Arc<AppState>, now_ms: u64)`
  - `pub async fn wait_connected(state: &Arc<AppState>, agent: &str, timeout: Duration) -> bool`
  - `pub fn reconcile(state: &Arc<AppState>, agent: &str)`
  - `pub fn transport_frame(state: &AppState, agent: &str, transport: &str) -> Option<Value>` — kayıtlı config'ten klonlayıp yalnızca `transport` alanını değiştirir (kayıt yazmaz).

- [ ] **Step 1: Testleri yaz**

`nyx-parity`'de `tests/attach_flow.rs` (mevcut `mixed_transports.rs` yardımcılarını kopyalayarak aynı desen: sunucu + poll agent başlat):

```rust
#[test]
fn poll_agent_upgrades_for_attach_and_returns_to_poll() {
    // 1. server + nyx-agent --transport poll başlat, listede "poll" görünene kadar bekle
    // 2. nyx-admin ile "attach <id>" gönder
    // 3. admin oturumunun pty moduna geçtiğini (admin-session-mode pty) bekle
    //    ve agent'ın API'de transport = "ws" göründüğünü doğrula
    // 4. detach; agent'ın transport'u poll'a döndüğünü doğrula
    // 5. provision kaydının baştan sona "poll" kaldığını doğrula
}
```

Bu adımlar mevcut test yardımcılarıyla (Proc, spawn, api çağrısı) uygulanır; sabit bekleme yerine 50 ms aralıklı `until` döngüsü kullan (mevcut testlerdeki desen).

Ayrıca `lib.rs` test modülünde saf mantık testi:

```rust
#[test]
fn sweep_detaches_after_the_ttl() {
    // iki girişli sahte durum: bir taze, bir eskimiş; sweep yalnızca eskimişi düşürür
}
```

- [ ] **Step 2: Başarısız olduğunu doğrula**

Run: `cargo test -p nyx-parity --test attach_flow`
Expected: FAIL — attach poll'da reddediliyor.

- [ ] **Step 3: Uygula**

- `attach.rs`: yukarıdaki imzalar. `begin`:
  - `state.registry.get_agent(agent)` `None` → `Err("unknown-agent")`.
  - `state.is_connected(agent)` veya `transport == Ws` → `Ok(true)`.
  - Aktif giriş varsa `refs += 1; last_ms = now` → `Ok(false)`.
  - Yoksa giriş ekle ve `let frame = transport_frame(state, agent, "ws").ok_or("agent-not-provisioned")?; state.registry.enqueue_control(agent, frame.to_string()); Ok(false)`.
- `transport_frame`: `state.provision.get(agent)?.config` içinden klonla; `config["transport"] = transport`; döndür. Kayıt yoksa `agent_ips` + `state.http_port` ile `{"transport": ..., "httpUrl": "http://<ip>:<port>", "wsUrl": "ws://<ip>:<port>"}` üret; o da yoksa `None`.
- `leave`: `refs -= 1`; 0'a inince girişi sil ve `transport_frame(state, agent, baseline)` push et (`baseline = provision.get(agent).transport`, yoksa `"poll"`).
- `sweep`: her giriş için `now - last_ms > attach_ttl*1000 || now - started_ms > attach_max*1000` ise girişi sil ve baseline push et. `run.rs`'te 10 sn'lik `tokio::spawn` döngüsü (`std::time` yerine `Instant`).
- `wait_connected`: 100 ms aralıkla `state.is_connected(agent)` yokla, `timeout`ta `false`.
- `reconcile`: giriş yok, `provision.get(agent).transport != "ws"`, `state.is_connected(agent)` (WS hello sonrası) → baseline frame push et. `ws.rs`'te hello işlendikten sonra çağır.
- AppState: `pub attaches: Mutex<HashMap<String, attach::Entry>>`; `run.rs`'te `state.http_port = port;`.
- Kayıt yazımı yok: `save_config` çağrılmaz.

- [ ] **Step 4: Testleri geçir**

Run: `cargo test -p nyx-parity --test attach_flow && cargo test -p nyx-server`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add rust/crates/nyx-server/src/attach.rs rust/crates/nyx-server/src/lib.rs rust/crates/nyx-server/src/run.rs rust/crates/nyx-server/src/ws.rs rust/crates/nyx-parity/tests/attach_flow.rs
git commit -m "feat: ephemeral ws attach state machine with ttl and reconciliation"
```

---

### Task 10: Attach yüzeyleri — admin CLI ve web terminal

**Files:**
- Modify: `rust/crates/nyx-server/src/admin.rs` (`admin-attach`, `admin-pty-in`, detach yolu)
- Modify: `rust/crates/nyx-server/src/api.rs` (`/api/agents/{id}/pty`)
- Modify: `rust/crates/nyx-server/src/lib.rs` (`send_pty` içinde `attach::touch`)

**Interfaces:**
- Consumes: `attach::{begin, touch, leave, wait_connected}` (Task 9).
- Produces: poll agent'a attach artık `attach-timeout` dışında reddetmez.

- [ ] **Step 1: Testi genişlet**

`tests/attach_flow.rs`'e ek senaryo:

```rust
#[test]
fn second_admin_survives_first_detach() {
    // iki admin bağlanır, biri "detach" eder; agent hâlâ ws'te ve diğer
    // oturum pty modunda kalır; ikisi de ayrılınca poll'a döner.
}
```

- [ ] **Step 2: Başarısız olduğunu doğrula**

Run: `cargo test -p nyx-parity --test attach_flow`
Expected: FAIL — detach ilk admin'de transport'u düşürüyor.

- [ ] **Step 3: Uygula**

- `admin.rs` `"admin-attach"`: mevcut taşıma `supports_pty` değilse önce `attach::begin(state, &agent)`; `Ok(false)` ise `attach::wait_connected(state, &agent, 2 × interval)` bekle; zaman aşımında `admin-attach-result` benzeri bir olayla `attach-timeout` döndür ve `attached` ayarlama. `Ok(true)` ise mevcut akış aynen.
- `"admin-pty-in"`: `attach::touch(state, agent)` ekle; `provisioned_pty` kontrolü aynı kalır.
- Detach yolu (`attached = None` / `"admin-detach"`): `attach::leave(state, &agent)`.
- `api.rs` `pty_ws`: `transport_supports_pty` kontrolünden önce `attach::begin` + `wait_connected`; başarısızsa `bad_request("attach-timeout")`; sonra mevcut kontroller.
- `lib.rs` `send_pty`: fan-out'tan önce `crate::attach::touch(self, agent)`.
- `set_session_mode` zaten attach sonrası mod geçişini adminlere bildiriyor; ek iş yok.
- **Gözlemlenebilirlik:** `api.rs` agent listesinde her satıra `"section": registry.schedule(...).1` ekle; sunucu durum cevabına (mevcut status/overview alanı) `"pollRps": poll_window` ve `"attaches": attaches.len()` ekle.

- [ ] **Step 4: Testleri geçir**

Run: `cargo test -p nyx-parity --test attach_flow && cargo test -p nyx-server`
Expected: PASS. `curl /api/agents` cevabında `section` alanı görünür.

- [ ] **Step 5: Commit**

```bash
git add rust/crates/nyx-server/src/admin.rs rust/crates/nyx-server/src/api.rs rust/crates/nyx-server/src/lib.rs rust/crates/nyx-parity/tests/attach_flow.rs
git commit -m "feat: attach upgrades poll agents from admin and web terminal"
```

---

### Task 11: Toplu taşıma göçü — `provision all <transport>`

**Files:**
- Modify: `rust/crates/nyx-admin/src/lib.rs` (komut ayrıştırma ve yardım metni)
- Modify: `rust/crates/nyx-server/src/admin.rs` (`admin-provision` işleyicisi)

**Interfaces:**
- Consumes: `ProvisionStore::list`, `admin::push_reconfigure`.
- Produces: `provision all poll` → her kayıt için reconfigure; sonuç `{ "ok": true, "agents": N }`.

- [ ] **Step 1: Testleri yaz**

`nyx-admin` ayrıştırma testi:

```rust
#[test]
fn provision_all_parses() {
    assert_eq!(parse(&["provision", "all", "poll"]), Parsed::Provision { agent: "all".into(), transport: "poll".into() });
}
```

(`parse` mevcut testlerdeki giriş fonksiyonunun adıyla eşleşecek şekilde uyarlanır.)

- [ ] **Step 2: Başarısız olduğunu doğrula**

Run: `cargo test -p nyx-admin provision`
Expected: FAIL — "all" reddediliyor.

- [ ] **Step 3: Uygula**

- `nyx-admin`: `"provision"` argümanında ikinci parça `"all"` kabul edilir; sunucuya tek `admin-provision` isteği `{agent: "all"}` gider; cevapta `agents` sayısı varsa "provisioned N agents -> poll" yazdırılır.
- `admin.rs`: `agent == "all"` ise `state.provision.list()` üzerinde döner, her biri için `push_reconfigure` çağırır ve sonuçta `{"ok": true, "agents": count}` döner. Tekil yol değişmez.

- [ ] **Step 4: Testleri geçir**

Run: `cargo test -p nyx-admin`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add rust/crates/nyx-admin/src/lib.rs rust/crates/nyx-server/src/admin.rs
git commit -m "feat: bulk transport migration via provision all"
```

---

### Task 12: Dokümantasyon

**Files:**
- Modify: `docs/transports.md`, `README.md`, `nyx.example.toml` (Task 3'te eklendi, kontrol), `docs/api.md`

**Interfaces:** yok.

- [ ] **Step 1: `docs/transports.md` güncelle**

Durum tablosunda `ws` → "istek üzerine (attach)"; `http-poll` → "varsayılan". Seçim bölümünü değiştir: boşsa `poll`; WS yalnızca `--transport ws` veya operatör attach. `/poll` cevap alanları (`nextMs`, `section`) ve POST hello kaydı. Attach akışı 5 adım. `provision all poll` göç komutu. Stealth istisnası.

- [ ] **Step 2: `README.md` ve `docs/api.md`**

Varsayılan taşıma cümlesini düzelt; `--poll-*` bayrakları; `/api/agents/{id}/pty` yeni davranışı (poll'da WS'e yükseltir, `attach-timeout`).

- [ ] **Step 3: Doğrula**

Run: `cargo test --workspace`
Expected: tüm testler PASS.

- [ ] **Step 4: Commit**

```bash
git add docs README.md nyx.example.toml
git commit -m "docs: poll as the default transport, attach flow and migration command"
```

---

### Task 13: Yük aracı ve dağılım doğrulaması

**Files:**
- Create: `rust/crates/nyx-loadtool/Cargo.toml`, `rust/crates/nyx-loadtool/src/main.rs`
- Modify: `rust/Cargo.toml` (members)

**Interfaces:**
- Consumes: sunucu `/poll` sözleşmesi, `--token` (fleet-wide bearer).
- Produces: `nyx-loadtool --url http://127.0.0.1:8080 --token T --agents 10000 --seconds 30`.

- [ ] **Step 1: Crate iskeletini ve aracı yaz**

`main.rs`:
- `--agents N`, `--url`, `--token`, `--seconds`, `--hello <on|off>` (varsayılan `on`; `off` eski agent'ı taklit eder: gövdesiz GET, `nextMs` yok sayılır).
- Her agent için bir tokio task: ilk istek POST + hello gövdesi (`agent`, `host="sim"`, `user="sim"`, `os="sim"`, `tags=[]`), sonra `nextMs` kadar uyu (min 50 ms), GET.
- Saniyelik istek sayılarını `Vec<AtomicU64>`'da topla; bitince saniye başına sayıları ve p50/p99 gecikmeyi yazdır; `nextMs` alanı görülmeyen cevap sayısını raporla.
- Fleet token ile auth: `Authorization: Bearer <token>` + `X-Nyx-Agent: <id>`.

Bağımlılıklar: `tokio full`, `reqwest 0.12` (`json`, `rustls-tls`), `serde_json`, `clap 4` (derive).

- [ ] **Step 2: Derle ve duman testi**

Run: `cargo build -p nyx-loadtool`
Expected: derlenir.

Ardından (elle, rapor için):
`nyx-server --token t --port 18080` başlat; `nyx-loadtool --url http://127.0.0.1:18080 --token t --agents 2000 --seconds 15`.
Expected: saniyelik dağılım düz (en yüksek/en düşük saniye oranı < 1.5), saniye başına ~`agents/interval` istek, sunucu ayakta.

- [ ] **Step 3: Commit**

```bash
git add rust/Cargo.toml rust/crates/nyx-loadtool
git commit -m "test: poll load generator for fleet-scale distribution checks"
```

---

## Kapanış kontrolü

- [ ] `cargo fmt --check && cargo clippy --workspace -- -D warnings && cargo test --workspace`
- [ ] `cargo test -p nyx-parity --test mixed_transports --test attach_flow --test broker`
- [ ] Eski agent simülasyonu: `nyx-loadtool --hello off` (GET-only, `nextMs` yok sayılır) ile sunucunun bilmeyen istemci altında ayakta kaldığı ve asgari aralık zorlamasının devreye girdiği görülür.
