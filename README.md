# C2 — Rust

Kendi makinelerini tek terminalden yönetmek için küçük bir araç kutusu:
seçili makinede gerçek (PTY) interaktif oturum, ya da tüm/etiketli gruba tek
komut. Server ve agent Rust ikilisidir (Windows v1).

## Gereksinimler

- Rust 1.99+ (stable, `x86_64-pc-windows-msvc`).
- Windows 10/11 hedefler (ConPTY), PowerShell 5.1.
- Server ve agent aynı LAN'da; agent server'a **dışarı** bağlanır.

## Derleme

```bash
cargo build --release --manifest-path rust/Cargo.toml
```

Tek komut (ana dizinden):

```powershell
.\build.ps1           # release build
.\build.ps1 -Test     # release build + testler
```

```bash
./build.sh            # release build
./build.sh --test     # release build + testler
```

İkililer:

- `rust/target/release/c2-server.exe`
- `rust/target/release/c2-agent.exe`

## Çalıştırma

Server (komut terminali aynı süreçte açılır):

```bash
rust/target/release/c2-server.exe --token <paylasilan-token> --port 8080
```

Token zorunlu; `--token` verilmezse `C2_TOKEN` ortam değişkeni okunur.

Agent (hedef makinede, tek `.exe`):

```bash
c2-agent.exe --server ws://<server-ip>:8080 --token <paylasilan-token> --id <ad> --tags web,db
```

`--id` varsayılan olarak bilgisayar adıdır. Agent önce WebSocket ile
bağlanır; üç ardışık hatadan sonra HTTP long-poll'a düşer ve WebSocket'i
yeniden dener. `C2_FORCE_POLL=1` ile doğrudan poll modunda başlatılabilir.

## Komutlar

```
c2> list                      # agent listesi
c2> use 1                     # canlı oturum (Ctrl+] ile ayrıl)
c2> run 1 "ipconfig"          # tek makinede tek komut
c2> all "hostname"            # tüm agent'lara
c2> tag web "uptime"          # etiketli gruba
c2> batch 3                   # toplu sonuç özeti
c2> .reset 1                  # takılan PTY'yi yeniden başlat
c2> .exit                     # çık
```

Canlı oturumda yazdığın her şey karşı tarafa gider (Ctrl+C dahil);
çıkmak için Ctrl+]. Terminal TTY değilse (ör. betikle besleniyorsa)
oturum satır bazında çalışır ve `.exit` ile ayrılır.

## Bilinen sınırlar

- Yalnızca Windows hedefler (v1).
- TLS yok; token düz metin gider. Güvenilmeyen ağlarda kullanma.
- Dosya transferi yok.
- Toplu (batch) komutlar tek satır kabul edilir; açık kalan blok sentinel
  beklemesine girer ve 300 sn sonra timeout ile shell yeniden başlar.
- Görev teslimi en-çok-bir-kezdir: bağlantı görev ortasında koparsa görev
  `unknown` olur ve otomatik yeniden çalıştırılmaz.
- Büyük çıktı görev başına 8 MB'ta (bayt) kırpılır (`truncated`).

## Geliştirme

```bash
cargo build --manifest-path rust/Cargo.toml --all-targets
cargo test --manifest-path rust/Cargo.toml --workspace
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
```

Parite harness'ı (`crates/c2-parity`) Node uygulaması silinmeden önce 45
kontrolü 0 farkla koştu; Node bacakları artık atlanır.

- Tasarım (Node dönemi): [docs/superpowers/specs/2026-11-24-c2-framework-design.md](docs/superpowers/specs/2026-11-24-c2-framework-design.md)
- Taşıma sözleşmesi: [docs/porting/PARITY-CONTRACT.md](docs/porting/PARITY-CONTRACT.md)
- Taşıma notları: [docs/porting/PORTING.md](docs/porting/PORTING.md)
- Mimari çizim: [docs/architecture.svg](docs/architecture.svg)
