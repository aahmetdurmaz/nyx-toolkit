# Nyx — Rust

Kendi makinelerini yönetmek için kendi kendine barındırılan Nyx / filo aracı.
Sunucu, agent ve operatör arayüzü; HTTP poll (varsayılan), talep üzerine
WebSocket, DNS ve mail taşımaları; Noise XK kimlik doğrulama; mesh ve fileless
çalıştırma.

## Bileşenler

| Bileşen | Ne yapar |
|---|---|
| `nyx-server` | Daemon. Agent'ları, admin kanalını, provisioning gateway'i, UI/API'yi, DNS ve beacon dinleyicilerini ve mesh bağlantılarını çalıştırır. |
| `nyx-agent` | Hedefte çalışan tek ikili. Gateway'den yapılandırma alır, WS/poll/DNS/mail ile bağlanır, komut/PTY çalıştırır, dosya indirir, kanal yokken beacon gönderir. |
| `nyx-admin` | İsteğe bağlı terminal istemcisi (SSH anahtarıyla `/admin` kanalı). Günlük kullanım için web UI yeterli. |
| `nyx-winmap` | Windows'ta bir PE'yi **diske yazmadan** bellekte çalıştıran map loader (agent fileless modu). |

Ayrıntılı kullanım: **[docs/kullanim.md](docs/kullanim.md)**

## Hızlı başlangıç

```powershell
# 1) derle
.\build.ps1

# 2) yapılandır (nyx.toml yoksa örnekten kopyala; varsa düzenle)
copy nyx.example.toml nyx.toml
#   [server] token, [ui] token, admin_keys ve agent_binary alanlarını doldur

# 3) sunucu
rust\target\release\nyx-server.exe --config nyx.toml
```

Açılışta log'da şunlar çıkar:

```
noise public key: <64 hex>          <- agent'ın pinleyeceği anahtar
provisioning gateway up ... port=8081
ready: ws/poll on 8080, gateway on 8081, ui on 8082
```

UI varsayılan olarak **sadece loopback** dinler; uzaktan SSH tüneliyle aç:

```bash
ssh -L 8082:127.0.0.1:8082 kullanici@sunucu
# tarayıcı: http://127.0.0.1:8082/api/ui
```

UI'da **New agent** → Windows/Linux seç → komutu kopyala. En kısa yol:

```powershell
rust\target\release\nyx-agent.exe --gateway <sunucu>:8081 --enroll <token> `
  --server-pubkey <hex> --id lab-1 --debug
```

Agent UI'da görünür; satırı seçip **Run command**, **Console** (PTY), **Uninstall**
kullanılabilir.

## Windows'ta gerçekten bellekte (fileless)

```powershell
powershell -ExecutionPolicy Bypass -File rust\tools\winmap\build.ps1

$env:NYX_GATEWAY="127.0.0.1:8081"
$env:NYX_ENROLL="<token>"
$env:NYX_SERVER_PUBKEY="<hex>"
$env:NYX_FILELESS="1"
$env:MAP="-"
Start-Process -FilePath rust\tools\winmap\nyx-winmap.exe `
  -RedirectStandardInput rust\target\release\nyx-agent.exe -NoNewWindow
```

`cmd.exe` içinde aynı iş: `nyx-winmap.exe < nyx-agent.exe` (PowerShell'de `<`
operatörü yoktur; `Start-Process -RedirectStandardInput` kullanın).

Agent imajı stdin'den okunur, bellekte map edilir; diske agent dosyası yazılmaz,
süreçte `agent` modülü görünmez, key/state dosyası oluşmaz. Ayrıntı ve loader
bayrakları: **[docs/winmap.md](docs/winmap.md)**.

Windows UI bootstrap'ı şimdilik *staged* (TEMP + self-delete) yolu kullanır;
yukarıdaki `nyx-winmap` yolu doğrulanmış in-memory yoldur ve sunucu
bootstrap'ına bağlanması sıradaki adımdır. Linux tarafında UI, `memfd` ile
gerçek fileless komut üretir.

## Dokümanlar

- [Kullanım kılavuzu](docs/kullanim.md) — config, UI, agent, taşımalar, beacon, mesh, sorun giderme
- [HTTP/WS API](docs/api.md) — REST uçları, admin protokolü, örnekler
- [Windows in-memory loader](docs/winmap.md) — `nyx-winmap` derleme/kullanım/teknik notlar
- [Taşıma protokolleri](docs/transports.md) — poll (varsayılan) / ws (attach) / dns / mail
- AI ajanı kullanımı: `.claude/skills/nyx/SKILL.md` + `nyx-admin --json` (tek-atım, JSON zarf)
- [Admin istemcisi](docs/admin-client.md) — `nyx-admin` protokolü (eski istemci, hâlâ çalışır)

## Doğrulama

```bash
cargo test --manifest-path rust/Cargo.toml --workspace
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
```

`crates/nyx-parity` gerçek sunucu + agent süreçleriyle uçtan uca test eder
(enrollment, WS/poll, DNS, mail, mesh, download hash doğrulama, UI/API).

## Bilinen sınırlar

- LAN için tasarlandı: agent ve UI kanallarında TLS yok. UI'yı SSH tüneliyle
  kullan; gerekirse `[firewall]` ile kaynak IP kısıtla.
- Dosya transferi tek yönlü (agent → server); mesh'te parçalı ve BLAKE3
  doğrulamalı.
- Görev çıktısı 8 MB ile kırpılır; teslim en-çok-bir-kez.
- Windows fileless yolu `nyx-winmap` ile doğrulandı; sunucu bootstrap'ına
  otomatik bağlanması henüz yok.