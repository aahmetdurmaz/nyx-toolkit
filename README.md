# C2 — Rust

Kendi makinelerini yönetmek için üç ikili:

- **c2-server** — daemon: agent bağlantıları + SSH anahtarıyla korunan admin kanalı. Yerel terminali yoktur.
- **c2-agent** — hedefte tek `.exe`; WebSocket (push) / HTTP long-poll (pull) ile server'a bağlanır.
- **c2-admin** — operatör konsolu; `/admin` kanalına SSH anahtarıyla bağlanır.

Windows v1 (ConPTY).

## Gereksinimler

- Rust 1.99+ (stable, `x86_64-pc-windows-msvc`), Windows 10/11, PowerShell 5.1.
- Admin için ed25519 SSH anahtarı (parolasız).

## Derleme

```powershell
.\build.ps1           # release (üç ikili)
.\build.ps1 -Test     # release + testler
```

```bash
./build.sh            # release
./build.sh --test     # release + testler
```

İkililer: `rust/target/release/c2-server.exe`, `c2-agent.exe`, `c2-admin.exe`.

## Kurulum

Admin anahtarı:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/c2_admin -C "c2 admin"
# sunucuya yetkili anahtar listesi (açık anahtar satırı):
cp ~/.ssh/c2_admin.pub authorized_keys
```

## Çalıştırma

Sunucu (terminal yok; istersen servis olarak çalıştır):

```powershell
c2-server.exe --token <token> --admin-keys .\authorized_keys --port 8080
```

Agent (hedef makinede):

```powershell
c2-agent.exe --server ws://<server-ip>:8080 --token <token> --id <ad> --tags web,db
```

Admin (operatör makinesinde):

```powershell
c2-admin.exe --server ws://<server-ip>:8080 --identity $HOME\.ssh\c2_admin
```

`--admin-keys` verilmezse/boşsa sunucu başlamaz. Dosya satır başına bir
açık anahtar içerir; yalnızca ed25519 desteklenir.

Taşımalar: varsayılan `ws` (kopmada otomatik HTTP long-poll). DNS tüneli
için sunucuda `--dns-port 5353`, agent'ta
`--transport dns --dns-server <server-ip>:5353`. Ayrıntı:
[docs/transports.md](docs/transports.md).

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
çıkmak için Ctrl+]. Terminal TTY değilse oturum satır bazında çalışır.

## Bilinen sınırlar

- Windows hedefler (v1); TLS yok (LAN), token/anahtar düz metin trafikte.
- Dosya transferi yok.
- Batch komutları tek satır; açık blok 300 sn sonra timeout + shell restart.
- Teslim en-çok-bir-kez: bağlantı koparsa görev `unknown`, otomatik tekrar yok.
- Görev çıktısı 8 MB (bayt) ile kırpılır.

## Doğrulama

```bash
cargo test --manifest-path rust/Cargo.toml --workspace
cargo clippy --manifest-path rust/Cargo.toml --workspace --all-targets -- -D warnings
cargo fmt --manifest-path rust/Cargo.toml --all -- --check
```

Harness: `crates/c2-parity` — gerçek server + agent + admin süreçleri,
üretilen geçici SSH anahtarıyla; WS ve pull modu, komut/batch/PTY ve yetkisiz
anahtar reddi.

- Admin kanalı: [docs/admin-client.md](docs/admin-client.md)
- Taşıma sözleşmesi/notları: [docs/porting/](docs/porting/)
- Mimari çizim: [docs/architecture.svg](docs/architecture.svg)
