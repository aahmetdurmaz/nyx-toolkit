# PORTING — Node.js → Rust

Parite sözleşmesi: `PARITY-CONTRACT.md`. Bu dosya uygulayıcı/reviewer notudur.

## Öğe eşlemesi

| Node (kaynak) | Rust (hedef) |
|---|---|
| `agent/protocol.js` — `MSG`, `validate` | `rust/crates/nyx-protocol` |
| `server/registry.js` — agent/task/batch/bekleyici | `rust/crates/nyx-registry` |
| `server/http.js`, `server/auth.js` | `rust/crates/nyx-server` (`http.rs`, `auth.rs`) |
| `server/ws.js` | `rust/crates/nyx-server` (`ws.rs`) |
| `server/cli.js` | `rust/crates/nyx-server` (`cli.rs`) |
| `server/index.js` | `rust/crates/nyx-server` (`main.rs`, `server.rs`) |
| `agent/transport-ws.js` | `rust/crates/nyx-agent` (`transport_ws.rs`) |
| `agent/transport-poll.js` | `rust/crates/nyx-agent` (`transport_poll.rs`) |
| `agent/shell-batch.js` | `rust/crates/nyx-agent` (`shell_batch.rs`) |
| `agent/shell-pty.js` | `rust/crates/nyx-agent` (`shell_pty.rs`) |
| `agent/result-outbox.js` | `rust/crates/nyx-agent` (`outbox.rs`) |
| `agent/agent.js` | `rust/crates/nyx-agent` (`main.rs`) |
| `test/unit/*.test.js` | crate içi `#[cfg(test)]` + `crates/*/tests/` |
| `test/e2e/*.test.js` | `rust/crates/nyx-parity` (diferansiyel harness) |

## Test eşlemesi

| Node testi | Rust karşılığı |
|---|---|
| protocol.test.js (4) | `nyx-protocol` birim testleri + vektör dosyası |
| registry.test.js (7) | `nyx-registry` birim testleri (enjekte edilebilir saat) |
| http.test.js (4) | `nyx-parity` HTTP diferansiyeli + `nyx-server` birim |
| ws.test.js (4) | `nyx-parity` WS diferansiyeli + `nyx-server` birim |
| shell-batch.test.js (6) | `nyx-agent` `shell_batch` testleri + diferansiyel |
| shell-pty.test.js (2) | `nyx-agent` semantik testleri |
| agent-transport.test.js (2) | `nyx-agent` + diferansiyel |
| result-outbox.test.js (2) | `nyx-agent` `outbox` testleri |
| cli-parse.test.js (1) | `nyx-server` `cli` birim testleri |
| agent-deploy.test.js (1) | Faz 5 sonrası: Rust agent tek klasör/ikili dağıtım notu |
| line-mode.test.js (2) | `nyx-parity`: betikle CLI, WS + pull |
| tty-mode.test.js (1) | `nyx-parity`: PTY semantik (bayt eşitliği değil) |

## Bilinçli sapmalar

1. **8 MB kesme:** Node karakter bazında, Rust bayt bazında keser (çok baytlı
   sınırda ≤1 karakter fark). Sözleşmede kabul edildi.
2. **PTY baytları:** ConPTY sarmalayıcısı farklı (node-pty vs portable-pty);
   semantik ölçüt uygulanır, bayt eşitliği aranmaz.
3. **Readline:** Rust CLI satır düzenleme geçmişi sunmaz; komut grameri ve
   raw mode davranışı aynıdır.
4. **Süreç içi olay yolu:** Node'da EventEmitter yamaları (`onWork`,
   `onPtyOut`); Rust'ta tipli kanallar (`tokio::sync`). Gözlemlenebilir
   davranış aynı, sözleşme dışı.

## Korunan tuhaflıklar

- Sentinel tam eşleşme; nonce; `$LASTEXITCODE` boşsa 0.
- Tarama kuyruğu son 64 KB; çıktı sayacı bayt.
- 9001h filtresi; Ctrl+] = 0x1D; non-TTY `use` satır + CR.
- WS pong'da lastSeen; eski soket guard'ı; 3 kaçırılan ping.
- at-most-once; `unknown` yeniden kuyruklanmaz.

## Follow-up listesi (taşımada düzeltilmeyecek)

- CLI resize dinleyici sızıntısı (Rust'ta yeniden tasarlanacak; faz 5 notu).
- `$LASTEXITCODE` PowerShell istisnalarını yansıtmıyor.
- Pull modunda resize/.reset sessiz; sessiz ölüm için sweeper yok.
- İstemde Ctrl+C çıkışı yok.
- Sabit zamanlı token karşılaştırması yok (LAN, TLS yok kapsamı).

## Doğrulama (kayıtlı)

Cut-over öncesi, Node uygulaması hâlâ yerindeyken:

- Node test paketi: **36/36** (`npm test`).
- Rust testleri: **32** (`cargo test --workspace`): 11 agent, 8 protokol,
  7 registry, 3 server, 3 parite testi.
- Diferansiyel harness: **45 kontrol / 0 fark**.
  - Operatör senaryoları: 5 senaryo × ~7 kontrol = 35
    (Node/Node, Rust/Rust, Node-server/Rust-agent, Rust-server/Node-agent,
    Rust/Rust pull modu).
  - Kenar komutları: 8 (exit=3 ve sentinel benzeri çıktı, iki uygulama).
  - Yanlış token reddi: 2.
- `cargo clippy --workspace --all-targets -- -D warnings`: **0 uyarı**.
- `cargo fmt --all -- --check`: **temiz**.

Faz 5 (cut-over): Node uygulaması silindi, `node-impl` etiketiyle git
geçmişinde duruyor. Silme sonrası parite harness'ının Node bacakları
otomatik atlanır; Rust bacakları **19 kontrol / 0 fark** ile yeşil
(2 senaryo × ~7 + kenar 4 + auth 1).

Silme sonrası doğrulama: `cargo build --all-targets --all-features`,
`cargo test --workspace` (32 test), `cargo clippy -D warnings` (0 uyarı),
`cargo fmt --check` (temiz).

## Sonraki mimari değişiklik (port sonrası)

Operatör konsolu sunucudan ayrıldı: `nyx-admin` ikilisi `/admin` WebSocket'ine
SSH anahtarı challenge-response ile bağlanıyor (bkz. `docs/admin-client.md`).
Parite harness'ı buna göre güncellendi: 14 senaryo kontrolü + 1 yetkisiz
anahtar kontrolü, 0 fark.

Koşulamayanlar:

- VM (`192.168.10.105`) port sırasında ağdan düştüğü için Rust agent'ın VM
  üzerinde çalıştırılması doğrulanamadı; `scripts/deploy-agent.md` ile
  tekrar denenmeli.
- TLS/uzun süreli ağ kesintisi senaryoları sözleşme dışı (v1).
