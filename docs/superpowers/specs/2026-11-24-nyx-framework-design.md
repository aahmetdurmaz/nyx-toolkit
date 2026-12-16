# Nyx Framework — Tasarım

Tarih: 2026-11-24 (rev. 2 — PTY kararı)
Durum: Onaylandı ve uygulandı (Node). Rust taşıması: `docs/porting/`.

## Amaç ve gerekçe

Kendi sunucularımı tek bir terminalden yönetmek için küçük, kolay bir araç kutusu.
İki ihtiyaç var:

1. **Canlı oturum:** seçtiğim bir makinede gerçek bir terminal — komutu yazarım,
   çıktı akar, `cd` gibi durumlar korunur, Ctrl+C karşıya gider, tam ekran
   programlar (TUI) ve istem soran araçlar çalışır.
2. **Toplu komut:** tüm makinelere ya da seçtiğim bir gruba tek komut gönderip
   sonuçları makine bazında etiketli görmek.

Şu an tek test hedefi: `192.168.10.105` üzerindeki Windows 11 VM
(WIN-KL1NPL7KAG1, kullanıcı `ahmet`, Node v26, PowerShell 5.1).
Mimari en baştan N makineye göre; yeni makine = agent klasörünü kopyala, çalıştır.

Başarı tanımı: yeni agent 10 sn içinde listede; `use`'ta `cd` kalıcı ve Ctrl+C
uzak süreci kesiyor; `all` sonuçları tek özet tabloda; bağlantı kopup gelince
komutlar kaybolmuyor.

## Kararlar

### Kullanıcının verdiği

- Operatör arayüzü **terminal** (harici GUI yok).
- Hem **toplu komut** hem **doğrudan canlı oturum**.
- **Push & pull**: kalıcı bağlantı varsa server iter, yoksa agent çeker.
- **Gerçek terminal (PTY)**, satır bazlı değil.
- **v1 sadece Windows** hedefler. Linux sonraki sürüm.

### Doğrulanmış teknik gerçekler (bu oturumda ölçüldü)

- `powershell -NoLogo -NoProfile -Command -` stdin'den satır satır komut alıyor,
  `cd` sonraki satırda korunuyor, çıktı komut başına akıyor. (Batch yolu için.)
- `node-pty@1.1.0` npm paketi win32-x64 için hazır `pty.node`, `conpty.dll`,
  `OpenConsole.exe` içeriyor → hedefte **derleme aracı gerekmez**.
- VM'de Node v26, git, Defender (gerçek zamanlı + tamper protection) açık;
  MSVC/Windows SDK yok (gerek de yok).
- VM Firewall: Domain açık, Private/Public kapalı. Agent yalnızca dışarı
  bağlanır; gelen port gerekmez.

## Hedefler

- Tek komutla server; agent klasörü kopyala-çalıştır.
- PTY tabanlı canlı oturum: keystroke'lar ham geçer, çıktı ham akar,
  pencere boyutu senkron, Ctrl+C/Ctrl+Z uzak tarafa gider.
- Broadcast: `all`, `tag <etiket>`; batch asenkron, sonuçlar özetlenir.
- WS koparsa long-poll'a otomatik düşer; komutlar aynı kuyruktan akar.
- Birden çok agent, en baştan.

## Kapsam dışı (v1)

- Linux/macOS hedefler.
- Gizlenme / AV-EDR atlatma; araç düz ve görünür kalır.
- Kalıcılık, autostart, servis kurulumu, yetki yükseltme.
- Dosya transferi (upload/download). *Push & pull = komut yönü.*
- TLS. Token düz metin gider (LAN). Sonraki sürüm.
- Server'da kalıcılık: durum bellekte. Süreç kapanınca geçmiş gider
  (opsiyonel JSONL log).

Antigol: "EDR'yi atlatmak". Bu bir yönetim aracı; hedefte görünür olması sorun değil.

## Mimari

```
operator terminali (raw mode + REPL)
      │
┌─────▼──────────────────────────────┐
│ server (Node 24, tek süreç)        │
│  HTTP :8080  /poll /input /result /heartbeat
│  WS   :8080  push kanalı (task, pty-*)
│  registry + task/batch kuyruğu     │
└─────▲──────────────────────────────┘
      │ bearer token
┌─────┴───────────────────┐
│ agent (Node ≥22, klasör)│  … N
│  node-pty (ConPTY)      │ → interaktif shell
│  child_process (pipe)   │ → batch shell
└─────────────────────────┘
```

### Agent

- `agent/` klasörü: `agent.js` + `node_modules/` (yalnızca `node-pty`).
  Dağıtım: klasörü kopyala (`agent-dist.zip`), `node agent.js ...`.
- Argümanlar: `--server ws://host:8080 --token <t> --tags web,db [--id ad]`.
- **İki shell, her agent'ta:**
  - *Interaktif shell*: node-pty ile ConPTY üzerinde `powershell -NoLogo -NoProfile`.
    `use` oturumu burada. Durum, TUI, Ctrl+C, boyutlandırma buradan.
  - *Batch shell*: `powershell -Command -` boru modunda. `run`/`all`/`tag` burada.
    Kuyrukla serileştirilir; sentinel (`__DONE_<taskid>_<nonce>__ $LASTEXITCODE`)
    ile bitiş tespit edilir.
  - İki shell birbirinin cwd'sini/durumunu etkilemez. `all "cd ..."` operatörün
    interaktif oturumunu bozmaz.
- Bağlantı: WS; 3 ardışık hata veya kopma → pull moduna geç
  (`GET /poll` long-poll 25 sn). 30 sn'de bir WS'i yeniden dener.
  Backoff 1→30 sn + jitter.
- Heartbeat: push modunda WS ping (server 15 sn'de bir); pull modunda
  `POST /heartbeat` 15 sn'de bir. `last_seen > 45 sn` → offline.

### Shell modelleri ve garantiler (reviewer sorularının karara bağlanması)

- **Teslim garantisi: at-most-once.** Görev agent'a verildiği an `running`.
  Sonuç gelmeden bağlantı koparsa görev `unknown` olur, **yeniden kuyruğa
  girmez**, agent yeniden çalıştırmaz. Operatör `batch`/durum çıktısında
  `unknown` görür ve gerekirse kendisi tekrar çalıştırır. (Aynı komutun iki kez
  çalışması, sessizce kaybolmasından daha tehlikeli.)
- **Sonuç raporlama tekrar denenir.** Agent, tamamlanmış görevin sonucunu
  gönderemezse task-id ile idempotent `POST /result` denemelerini sürdürür
  (execution değil, yalnızca rapor tekrarı).
- **Pull modunda canlı akış vardır.** PTY çıktısı 100 ms'de bir parçalar halinde
  `POST /result` ile gider; operatörün tuşları bir sonraki held `/poll` yanıtıyla
  iner. LAN'da gecikme fark edilmez.
- **Takılan komut:** batch görevlerde varsayılan 300 sn timeout → görev `timeout`,
  batch shell öldürülüp yeniden başlatılır. İnteraktif PTY'de otomatik timeout
  yok; operatör komut modunda `.reset <n>` ile PTY'yi yeniden başlatır (durum kaybı).
- **Batch bitişi:** `all` derhal bir batch id döndürür (bloklamaz). Agent başına
  bekleme 30 sn; özet `ok / timeout / offline / unknown` durumlarıyla `batch <id>`.
- **Eşzamanlılık:** her shell kendi kuyruğunda sıralı. Aynı anda tek `use` oturumu.

### Server

- Node 24, tek süreç, tek port. Bağımlılık: `ws`.
- Bellekte: agents, tasks, batches. JSONL log opsiyonel.
- Auth: tüm HTTP `Authorization: Bearer <t>`; WS ilk frame'i
  `{"type":"hello","token":...}` (5 sn içinde gelmezse kapat).

### Protokol

- Push (WS): `hello`, `task`, `pty-open/pty-in/pty-out/pty-resize/pty-close`,
  `out/done` (batch), `ping/pong`.
- Pull (HTTP): `/poll` (bekleyen task + pty-in parçalarını döner, yoksa 25 sn
  tutar), `/result` (batch + pty-out parçaları), `/heartbeat`, `/health`.
- PTY verisi base64; ekran boyutu `pty-resize`.

## Operatör CLI

```
nyx> list
nyx> use 2                # raw mode; tuşlar doğrudan karşıya
      (içindeyken: Ctrl+] = detach)
nyx> .reset 2             # takılan PTY'yi yeniden başlat
nyx> all "hostname"
nyx> tag web "uptime"
nyx> run 3 "ipconfig"
nyx> batch 7
```

- `use` sırasında yerel terminal raw mode'a girer; tüm baytlar karşıya gider,
  karşıdan gelen baytlar doğrudan yazılır. Tek çıkış: Ctrl+] (0x1D).
- Normal modda `.` ile başlayan satırlar yerel direktif.
- Ctrl+C interaktif oturumda uzak tarafa gider (beklenen davranış).

## Kısıtlar

- Host: Windows 11 + Node v24. Hedef: Windows 11 + Node v26.
- Agent dağıtımı klasör halinde (node_modules dahil, ~5 MB). Tek dosya değil;
  PTY kararı bunu gerektirdi.
- Defender açık; hiçbir gizleme tekniği yok.
- VM şifresi ve token hiçbir dosyaya/anıya/dokümana yazılmaz.

## Builder'a bırakılanlar

- Dosya düzeni, modül ayrımı, test çerçevesi.
- PTY framing, backpressure, büyük çıktı sınırı (öneri: görev başına 8 MB,
  sonrası kırpma + uyarı), ANSI passthrough davranışı.
- Sentinel kaçışları ve batch shell'de çok satırlı komut sınırlaması (tek satır
  varsayımı + timeout/kurtarma ile).
- Windows'ta PowerShell çıktı kodlaması, `$LASTEXITCODE` kullanımı.
- Log biçimi, hata mesajları.

## Kabul testleri

1. Server + agent; `list` 10 sn içinde agent'ı gösterir.
2. `use` → `whoami` doğru kullanıcı.
3. `use` içinde `cd C:\` sonrası `pwd` aynı dizini gösterir (PTY durumu).
4. `use` içinde `ping -t localhost` → Ctrl+C uzak süreci keser.
5. `use` içinde istem soran bir araç (`nslookup`) etkileşimli çalışır.
6. Pencere boyutu değişince uzak PTY uyum sağlar (yeniden boyutlandırma).
7. `all "hostname"` tüm agent'lardan sonuç toplar; `batch <id>` özeti doğru.
8. WS koparılınca agent pull'a düşer; `use` akışı ve batch komutu çalışır.
9. Yanlış token: HTTP ve WS reddedilir.
10. Batch komutu 300 sn'yi aşınca `timeout` olur, shell yeniden başlar.
11. Bağlantı görev sırasında koparsa görev `unknown` olur, yeniden çalışmaz.

## Uygulama notları (2026-11-24)

- 12 görev tamamlandı; birim + uçtan uca testler yeşil.
- Yerel kabul turu geçti: `list`, `all "hostname"`, `use` içinde komut, oturumdan ayrılma.
- VM (`192.168.10.105`) kabul turu yapılamadı: VM oturum sırasında ağdan düştü
  (destination host unreachable). `scripts/deploy-agent.md` ile tekrar denenmeli.
- PTY oturumunda uzak ConPTY `\x1b[?9001h` (Win32 input mode) gönderirse yerel
  konsol girdisi kayıt biçimine döner ve Ctrl+] ham bayt olarak gelmez; CLI bu
  diziyi gösterimden filtreler.
