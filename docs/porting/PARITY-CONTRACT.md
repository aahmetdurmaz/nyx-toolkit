# Parity contract — Node.js → Rust

Bu belge, taşımanın "bitti" tanımıdır. Rust kodu yazılmadan önce yazıldı;
her ölçüm bu sözleşmeye karşı raporlanır.

## 1. Nihai durum

**A — Replacement.** Server da agent da Rust ikilisi olarak çıkar; Node
uygulaması faz 5'te silinir (git geçmişinde `node-impl` etiketiyle kalır).
Kalıcı bir dil bağı (binding) yoktur; sınır süreç/ağ sınırıdır.

## 2. Parite birimi

İki birim birlikte:

1. **Ağ protokolü** — server ↔ agent arasındaki HTTP istekleri/yanıtları ve
   WebSocket frame'leri (JSON alanları, durum kodları, hata gövdeleri).
2. **Operatör davranışı** — betiklenmiş stdin dizilerine karşı CLI'ın
   gözlemlenebilir çıktısı (komut kabulü, tablo/özet satırları, oturum
   açma/ayrılma).

Batch shell'in gözlemlenebilir çıktısı (state, exitCode, output baytları)
birinci birimin parçasıdır; PTY bayt akışı değildir (aşağıya bak).

## 3. Kabul edilebilir farklar

- Zamanlama: long-poll tutma ±1 sn, timeout ±%10, heartbeat/ping jitter.
- PTY bayt akışı: terminal render'ı, escape dizileri ve satır sarma farklı
  olabilir. PTY için semantik ölçüt geçerlidir: işaret metni çıktıda görünür,
  Ctrl+C uzak süreci durdurur, Ctrl+] ayrılır, resize hatasız kabul edilir.
- JSON nesne anahtar sırası; log/teşhis metinleri (testler bunlara dayanmaz).
- 8 MB sınırında çok baytlı karakter kesme noktası: Node karakter, Rust bayt
  bazında keser. Bilinçli sapma (follow-up olarak da yazıldı).
- Eşzamanlı iki `use` oturumu yok (tek oturum tasarım kararı).

## 4. Kabul edilemeyen farklar

- HTTP durum kodları ve JSON gövde şekli/alanları.
- Token kabul/ret; yanlış token'da 401 / WS kapanışı.
- Görev durum makinesi: `queued → running → done|error|timeout|unknown`;
  at-most-once (kuyruktan çıkan görev yeniden çalışmaz; kopmada `unknown`).
- Batch özeti: agent başına state/exitCode/output; sıra agent sırasıyla.
- Batch shell: exit code (yerel komut yoksa 0), `cd` kalıcılığı, sentinel
  çakışmasında erken bitmeme, timeout'ta shell restart, 8 MB cap.
- CLI komut grameri ve direktifleri (`list/use/run/all/tag/batch`,
  `.exit/.help/.reset`), ayrılma davranışı, non-TTY satır modu.
- Pull modunda PTY girişinin `/poll` yanıtıyla inmesi ve çıktının `/result`
  ile dönmesi; WS koptuğunda aynı kuyruğun kullanılması.
- 9001h (Win32 input mode) filtresi; `$LASTEXITCODE` boşsa 0.

## 5. Ölçüm

- **Karakterizasyon:** Node testleri (36) davranışın kaynağıdır; Rust
  testleri bunların aynasıdır (aynı girdiler, aynı gözlem).
- **Diferansiyel harness:** aynı korpus hem Node hem Rust uygulamasına
  koşar; `karşılaştırılan girdi / fark sayısı` raporlanır. Sıfır fark, dokuz
  girdiyle "parite" değildir; payda her zaman raporlanır.
- Harness `cargo test -p nyx-parity` ile çalışır; faz 3'ten itibaren her
  koşuda yeşil olmalıdır.

## 6. Korpus sınıfları (en az)

1. Protokol doğrulama vektörleri (geçerli/geçersiz her tip, sınır değerler).
2. HTTP: `/health`, `/poll` (boş/dolu/ptyIn), `/result` (final + pty-out),
   `/heartbeat`, yetkisiz, bozuk JSON, 200 KB ve 8 MB yakını gövde.
3. WS: hello yok/zaman aşımı, yanlış token, task push, done/pty-out,
   pong, eski soket kapanması.
4. Batch shell: başarılı, hata kodu, `cd` kalıcılığı, sentinel benzeri çıktı,
   300 ms timeout, 9 MB çıktı.
5. CLI: list (boş/dolu), all, tag, run, batch özeti, use satır modu,
   `.reset`, hatalı komutlar.
6. Ağ hatası: görev sırasında WS kopması → `unknown`, rapor yeniden deneme.

## 7. Taşınmayanlar (bilinçli)

- Node'a özgü `node-pty` sarmalayıcısı; yerine `portable-pty` (ConPTY).
- JS'in `Buffer`/UTF-16 davranışına özgü yardımcılar; Rust'ta `String`/`[u8]`.
- Readline'ın satır düzenleme geçmişi; Rust CLI minimal satır okuma kullanır
  (gözlemlenebilir davranış aynı: satır komutları, raw mode, Ctrl+]).
- Boş `sockets`/istemci kütüphanesi soyutlamaları.

## 8. Strateji

**Strangler at a process boundary.** Sınır zaten ağ protokolü:
1. Rust server, mevcut Node agent ile aynı protokolü konuşur (diferansiyel).
2. Rust agent, mevcut Node server ile aynı protokolü konuşur.
3. İkisi birlikte; CLI betikleri iki uygulamada karşılaştırılır.
4. Node silinir, etiketlenir.

## 9. Değişmezler (quirks)

- Sentinel: `__DONE_<task>_<nonce>__ $LASTEXITCODE`; yalnız tam eşleşme biter;
  nonce her görevde yeni.
- Tarama kuyruğu son 64 KB ile sınırlı; çıktı bayt sayacı 8 MB.
- `/result` gövde sınırı 16 MB; diğer POST'lar 64 KB.
- WS: 5 sn hello, 15 sn ping, 3 kaçırılan ping → kapat, pong'da lastSeen.
- Hiçbir yerde gizlenme/evasion yok; token düz metin.
