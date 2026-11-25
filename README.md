# C2 — küçük yönetim iskeleti

Kendi makinelerini tek terminalden yönetmek için küçük bir araç kutusu:
seçili makinede gerçek (PTY) interaktif oturum, ya da tüm/etiketli gruba
tek komut. Windows hedefler için v1.

## Gereksinimler

- Node.js ≥ 22 (server tarafında ≥ 24 önerilir).
- Windows hedeflerde PowerShell 5.1.
- Server ve agent aynı LAN'da; agent server'a **dışarı** bağlanır.

## Kurulum

```bash
npm install
npm --prefix agent install
```

`node-pty` paketi win32-x64 için hazır derlenmiş ikili içerir; hedefte
derleme aracı (Visual Studio Build Tools) gerekmez.

## Çalıştırma

Server (komut terminali aynı süreçte açılır):

```bash
node server/index.js --token <paylasilan-token> --port 8080
```

Token zorunlu; `--token` verilmezse `C2_TOKEN` ortam değişkeni okunur.

Agent (hedef makinede):

```bash
node agent.js --server ws://<server-ip>:8080 --token <paylasilan-token> --id <ad> --tags web,db
```

`--id` varsayılan olarak bilgisayar adıdır. Agent önce WebSocket ile
bağlanır; üç ardışık hatadan sonra HTTP long-poll'a düşer ve 30 saniyede
bir WebSocket'i yeniden dener. `C2_FORCE_POLL=1` ile doğrudan poll modunda
başlatılabilir.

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

Mimari çizim: [docs/architecture.svg](docs/architecture.svg) (tarayıcıda açılır).

## Bilinen sınırlar

- Yalnızca Windows hedefler (v1).
- TLS yok; token düz metin gider. Güvenilmeyen ağlarda kullanma.
- Dosya transferi yok.
- Toplu (batch) komutlar tek satır kabul edilir; açık kalan blok sentinel
  beklemesine girer ve 300 sn sonra timeout ile shell yeniden başlar.
- Görev teslimi en-çok-bir-kezdir: bağlantı görev ortasında koparsa görev
  `unknown` olur ve otomatik yeniden çalıştırılmaz.
- Büyük çıktı görev başına 8 MB'ta kırpılır (`truncated`).

## Geliştirme

```bash
npm test        # birim + uçtan uca (TTY testi dahil)
```

Tasarım: `docs/superpowers/specs/2026-11-24-c2-framework-design.md`
Plan: `docs/superpowers/plans/2026-11-24-c2-framework.md`
