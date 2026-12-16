# Poll birincil taşıma — tasarım

Tarih: 2026-11-30
Durum: onaylandı (sohbet), plan bekliyor

## Amaç

Agent sayısı on binler mertebesine çıktığında WebSocket her agent için kalıcı
bir bağlantı + sunucuda push makinesi demek; bu ölçekte taşınmaz. Bu yüzden
**varsayılan taşıma poll** olacak, WS ise operatörün talep ettiği tek tek
agent'lar için açılan bir kanal olarak kalacak.

İkinci sorun: tüm agent'lar aynı saniyede poll atarsa 10 bin istek aynı ana
düşer. Sunucu, her agent'a bir **zaman dilimi (section/slot)** atayarak yükü
periyodun tamamına yayacak; ayrıca her poll cevabında bir sonraki poll
zamanını (`nextMs`) döndürerek sürünün ritmini tek yerden yönetecek.

## Hedefler

- 10 bin agent'ta poll trafiği düz dağılır; saniye başına eşit yük, sabit burst yok.
- Poll varsayılan: provisioning, agent varsayılanı ve session mode poll'u işaret eder.
- Sunucu poll cevabında `nextMs` döndürür; agent bu süre kadar bekler. Ritim sunucuda.
- Sunucu yük altında aralığı uzatabilir (emniyet valfi), iş birikince kısaltabilir (drain).
- Operatör isterse tek bir agent'ı canlı WS'e yükseltir (shell/PTY), işi bitince düşürür.
- Beacon modu `stealth` olan agent'lar zamanlanmaz; onların ritmi bilinçli olarak rastgele.

## Hedef dışı

- WS'in tamamen kaldırılması. `--transport ws` ve provisioning'de `ws` seçilebilir kalır.
- DNS/mail taşımalarında değişiklik. Onların kendi ritmi var, bu tasarım onlara dokunmaz.
- Çoklu sunucu/broker ölçeklendirme mimarisi. Mesh olduğu gibi kalır; her agent
  birincil node'una poll atar.

## Anti-hedefler (teknik olarak çalışsa da başarısız sayılır)

- Poll sıcak yolunda disk yazımı veya agent listesinin tamamını tarayan O(n) iş.
- Her agent'ın kendi rastgele uyduğu bir ritim (sunucu kontrolü kaybolur, burst geri gelir).
- Bağlantı tutan long-poll'un varsayılan olması: 10 bin açık istek, sunucuda
  bellek ve fd baskısı. Varsayılan poll kısa poll'dur (anında cevap).
- PTY/shell'in poll üzerinden denenmesi. PTY yalnızca WS'te.

## Sözleşme değişiklikleri

### `/poll` cevabı

Mevcut alanlar korunur, iki alan eklenir:

```json
{ "tasks": [], "ptyIn": [], "control": [], "messages": [],
  "nextMs": 4180, "section": 2 }
```

- `nextMs`: agent'ın bir sonraki poll'a kadar bekleyeceği süre (ms). Sunucu her
  cevapta hesaplar. Agent `nextMs` yoksa eski davranışla (hemen) devam eder — geriye uyum.
- `section`: agent'ın atandığı zaman dilimi; operatör panelinde görünür, agent
  karar için kullanmaz (karar sunucuda).

### Varsayılan taşıma

- `Server::default_transport` varsayılanı `ws` → `poll`.
- `provision::build_config`: servis edilemeyen taşıma düşüşü `ws` yerine `poll`'a
  düşer (dns/mail kapalıysa, bilinmeyen isim varsa).
- Agent: `--transport` boşsa ve dns/mail türetilmiyorsa varsayılan `poll`.
  `--server` yine gerekli; poll `httpUrl` kullanır, `wsUrl` şart değil.
- `transport_supports_pty` değişmez: yalnızca `ws`.

### Kayıt ve canlılık sözleşmesi (heartbeat'in poll'a katlanması)

Bugün poll agent'ı registry'ye **yalnızca** `/heartbeat` ile giriyor
(`lib.rs:635` upsert + `broker.ensure_agent`); `touch_agent` bilinmeyen id'de
`None` döner ve hiçbir şey yapmaz. Yani heartbeat görevini olduğu gibi silmek,
poll agent'larını hiç listede göstermez. Bu yüzden sözleşme şöyle değişir:

- Agent, bir poll kanalına **ilk girdiğinde** `POST /poll?agent=<id>` atar;
  gövde mevcut hello alanlarını taşır (`host`, `user`, `os`, `tags`, `machineid`).
- Sunucu isteği alırken `touch_agent` `None` dönerse gövdeden upsert eder,
  `Transport::Poll` işaretler ve `broker.ensure_agent`'ı **yalnızca o ilk
  istekte** çağırır. Sonraki bütün poll'lar gövdesiz `GET /poll?agent=` olur.
- Agent, taşıma değişiminden sonraki ilk poll'da ve süreç yeniden başladığında
  yine POST (hello) ile başlar.
- Eski agent'lar (`GET` + timer'lı `POST /heartbeat`) bozulmaz: `/heartbeat`
  endpoint'i ve upsert yolu geriye uyum için kalır. Yeni agent'ta ayrı
  heartbeat **döngüsü** yoktur; 10 bin agent'ta ~667 rps'lik gereksiz yük silinir.

### Poll agent'ları broker mesajlarını tüketir

Sunucu poll cevabında `messages` döndürüyor (`lib.rs:526`) ama agent poll
döngüsü yalnızca `tasks`, `ptyIn`, `control` işliyor (`nyx-agent/src/lib.rs:406`).
Varsayılan WS iken bu fark edilmiyordu; varsayılan poll olunca her agent'ın
broker yolu bozulur. Poll döngüsü `messages` dizisini de `route_incoming`'e
verir (tip `msg::MSG`). Broker teslimi poll üzerinden de parity kapsamındadır.

### Talep üzerine WS (attach)

Yeni bir taşıma protokolü icat edilmez; mevcut `RECONFIGURE` çerçevesi kullanılır:

1. Operatör panelde/CLI'da bir agent'a "canlı bağlan" der. İki yüzey de aynı
   sunucu fonksiyonunu çağırır: admin kanalındaki `admin-attach` **ve** web
   panelinin `GET /api/agents/{id}/pty` yolu (bugün poll için
   "this transport has no pty" dönüyor).
2. Sunucu o agent'a `{type:"reconfigure", transport:"ws", config:{...}}` kontrol
   çerçevesi kuyruklar. Agent bir sonraki poll'unda alır (en kötü ~interval).
3. Agent WS'e geçer, `hello` atar; sunucu agent'ı WS'te görür.
4. Admin yüzeyi, agent WS'te görünene kadar "bağlanıyor" durumunda bekler
   (azami `2 × interval`). Süre dolarsa operatöre açık hata döner
   (`attach-timeout`) ve agent poll'da kalır; otomatik yeniden deneme yok.
5. Bitiş: operatör detach eder, ya da `attach_ttl_secs` (varsayılan 300 sn)
   dolunca sunucu `{transport:"poll"}` reconfigure'ü push eder. TTL; operatör
   girdisi **ve** PTY çıktısı akarken yenilenir (uzun süren bir komutun çıktısı
   oturumu kesmez), ama `attach_max_secs` (varsayılan 2 saat) mutlak üst sınırdır.
6. Aynı agent'a birden çok admin: attach referans sayılır. Detach/TTL yalnızca
   **son** admin ayrıldığında poll'a düşürür; biri ayrılırken diğerinin oturumu
   kesilmez.
7. Agent tarafında attach WS'i kendiliğinden kapanırsa mevcut davranış geçerli:
   3 başarısız denemeden sonra poll'a düşer.

**Attach kalıcı değildir.** Reconfigure attach için provision kaydını
**yazmaz** (`save_config` çağrılmaz): böylece `ws`'i bilerek seçmiş bir agent'ın
kaydı TTL detach'inde `poll`'a ezilmez, sunucu çökmesi agent'ı kalıcı `ws`'te
bırakmaz. Kayıtlı taşıma = baseline. Sunucu yeniden başlarsa ve bir agent WS
`hello`suyla gelirse: baseline `poll` ve aktif attach yoksa sunucu reconfigure
`poll` push eder (uzlaştırma). Aktif attach durumu yalnızca bellekte tutulur;
yeniden başlatmada kaybolması doğru davranıştır (operatör yeniden bağlanır).

**Attach hedef URL'i:** provision kaydındaki `wsUrl` önceliklidir. Yoksa (doğrudan
mod agent'ları) sunucu, o agent'ın poll isteğinin kaynak IP'sinden
`ws://<peer-ip>:<http-port>` türetir; bu yüzden doğrudan mod attach'ı da çalışır
(localhost parity testleri dahil). İkisi de yoksa attach reddedilir.

## Zamanlama algoritması (sunucu)

Kavramlar:

- `interval_ms` = `poll.interval_secs * 1000` (varsayılan 5 sn).
- `sections` = periyot içindeki dilim sayısı (varsayılan 5 → dilim genişliği 1 sn).
- Agent'ın fazı: `section = hash(agent_id) % sections`;
  `phase_ms = section*width + hash2(agent_id) % width` (alt saniye jitter'ı,
  agent'ın kendi kimliğinden türetilir, yeniden başlatmada da aynı kalır).

Her poll'da:

```
now  = şu anki epoch ms
off  = (now - interval_start) mod interval_ms
next = phase_ms - off;  if next <= 0 { next += interval_ms }
next = clamp(next, poll.min_next_ms, interval_ms)
```

Yani her agent periyotta hep aynı faza düşer; sürü interval boyunca eşit yayılır.
İlk poll'da agent fazını böylece öğrenir (sunucu söyler), kendisi hesap yapmaz.

Ek kurallar:

- **Drain:** cevapta iş döndüyse `next = min(next, drain_ms)` (varsayılan 750 ms,
  agent kimliğine göre ±250 ms jitter). Kuyruk boşalana kadar hızlı tur, ama
  yine fazlara dağılmış — toplu komut 10 bin agent'a burst üretmez.
- **Emniyet valfi:** sunucu saniyelik poll sayacını tutar; `poll.max_rps`
  (varsayılan 5000) aşılırsa `next` en çok 4× uzatılır (kademeli geri çekilme).
- **Asgari aralık zorlaması (eski agent koruması):** `nextMs`'i bilmeyen eski
  poll agent'ları hemen yeniden poll atar ve sunucu-önce dağıtımda kendini
  istek fırtınasına sokar. Bu yüzden sunucu, agent başına son poll zamanını
  tutar; gelen istek `min_next_ms`'ten (varsayılan 200 ms) daha erken geldiyse
  cevabı kalan süre kadar bekletir (üst sınır `interval_ms`). Bu, her agent için
  en fazla bir kısa beklemedir; eski agent'ları da kapsar. `nextMs` bilen
  agent'ta bu yol neredeyse hiç tetiklenmez.
- **Stealth:** agent'ın beacon modu `stealth` ise sunucu faz atamaz; sunucu yine
  `nextMs` döndürür ama agent bunu genişletir (`nextMs × [1,4)` rastgele) —
  gözlemlenebilir bir ritim oluşmasın. Sunucu stealth agent için faz varsaymaz.
- Saat farkı: `nextMs` göreli süredir (mutlak zaman değil); agent'ın saatiyle
  sunucunun saati arasındaki fark önemsiz.
- **Offline eşiği:** sabit `OFFLINE_MS = 45 sn` yeterli değil; operatör
  `interval_secs`'i büyütürse (ör. 15 sn) her agent poll'lar arasında offline
  görünür. Eşik sunucu başlangıcında `max(45 sn, 6 × interval_secs)` olarak
  hesaplanır ve registry'ye verilir; stealth agent'ın 4× genişletmesi de bu
  sınırın içinde kalır. 45 sn yalnızca alt sınırdır.

Sıcak yol maliyeti: poll başına registry'de O(1) mutasyon (`last_seen`), faz/faz
hesabı saf aritmetik. 10 bin agent / 5 sn = ~2000 rps; registry tek kilidi bu
yükte sorun değil (mikrosaniye mertebesi kritik bölge).

**Sıcak yolda disk:** bugün poll handler, registry dışında üç kalıcı katmana
dokunuyor; varsayılan poll olunca bu her istekte olur. Kararlar:

- `broker.pending()` her poll'da SQLite bağlantısı açıp JOIN çalıştırıyor
  (2000 rps'te saniyede 2000 sorgu). Broker'a bellekte "bu agent için bekleyen
  yok" negatif önbelleği eklenir; publish/ack/subscribe'ta geçersiz kılınır.
  Bekleyen olduğunda sorgu yine çalışır — nadir yol.
- Beacon modu sunucuda **okunmaz**: stealth genişletmesini agent kendi yapar,
  sunucunun modu bilmesi gerekmez. Bu yüzden poll başına SQLite `beacon()`
  sorgusu da yoktur.
- Kanal token doğrulaması redb'de in-process B-tree lookup; µs mertebesinde,
  bu yükte kabul edilir, önbellek eklenmez (ölçüm gerekirse sonra).

## Config

```toml
[server]
default_transport = "poll"   # varsayılan artık bu

[poll]
interval_secs = 5      # poll periyodu
sections = 5           # periyot içindeki dilim sayısı
jitter_ms = 250        # drain fazı jitter'ı
min_next_ms = 200      # iki poll arası asgari boşluk
drain_ms = 750         # iş dönünce hızlı tur aralığı
max_rps = 5000         # emniyet valfi eşiği
attach_ttl_secs = 300  # canlı WS oturumunun azami boşta ömrü
attach_max_secs = 7200 # canlı WS oturumunun mutlak üst sınırı
```

CLI eşdeğerleri: `--poll-interval`, `--poll-sections`, `--poll-attach-ttl`,
`--default-transport`. CLI config dosyasını ezer (mevcut kural).

### Mevcut filo: göç

`default_transport` yalnızca kaydı olmayan agent'ları etkiler; gateway'e bir kez
bağlanmış her agent'ın kaydında `transport = ws` yazılı. Bu yüzden varsayılanı
değiştirmek mevcut filoyu **kendiliğinden poll'a taşımaz**. Otomatik yeniden
yazma yapılmaz (operatörün bilinçli `ws` seçimini ayırt etmek imkânsız). Bunun
yerine açık bir operatör komutu eklenir:

```powershell
nyx-server provision --transport poll --all   # ya da --agents a1,a2 / --tag x
```

Komut seçilen kayıtları yeniden provision eder; agent bunu bir sonraki
check-in/poll'unda reconfigure olarak alır. Varsayılan olarak hiçbir şey
değişmez.

## Agent değişiklikleri

- Poll döngüsü: cevaptaki `nextMs` kadar uyur (clamp: `min_next_ms`..1 saat);
  hata durumunda üstel geri çekilme (1 sn → 60 sn, jitter'lı). Mevcut döngü
  beklemesizdir; bu değişir.
- Poll taşımasında ayrı heartbeat görevi başlatılmaz.
- Beacon modu `stealth` ise `nextMs` agent tarafında `[1,4)×` rastgele çarpılır.
- Varsayılan taşıma poll; `NYX_FORCE_POLL` bayrağı korunur (test/uyumluluk).
- Attach: reconfigure ws ile mevcut `start_transport` WS açılışı; detach/TTL
  reconfigure poll ile geri dönüş. Yeni kod yolu yok, mevcut çerçeve yolu.

## Sunucu değişiklikleri

- `poll` handler: `wait_for_work` yerine anında `collect_work` + `next` hesabı
  (long-poll varsayılan kalkar). `POLL_HOLD` sabiti ve long-poll beklemesi
  kaldırılır (ya da `hold=1` parametresiyle opsiyonel bırakılır — karar: kaldır).
- Faz/`section` atama ve `next` hesabı `nyx-registry`'de `PollPlan` olarak
  tutulur; kimlikten türetildiği için kalıcı değil, yeniden doğar.
- Emniyet valfi sayacı `AppState`'te atomik sayaç.
- `admin-attach`: poll taşımasında reddetmek yerine reconfigure ws kuyruklar;
  `attach_ttl` zamanlayıcısı; detach'te reconfigure poll.
- Provisioning varsayılanı ve düşüş zinciri poll'a çevrilir.
- Gözlemlenebilirlik: `poll rps`, `section başına agent`, `attach sayısı`
  sayaçları; admin panelde poll taşıması ve section gösterilir.

## Test planı

- Birim (`nyx-registry`): faz dağılımı eşit (10 bin sentetik id → section'lar
  dengeli, her dilimde benzer sayı); `next` sınırları; drain kuralı; stealth
  genişletmesi; saat farkı kayması.
- Birim (`nyx-agent`): `nextMs` uyuma, clamp, hata geri çekilmesi.
- Entegrasyon: sunucu + N sahte agent (ör. 2000) ile bir periyot boyunca
  saniyelik istek dağılımı ölçümü — hedef: sapma < ±10%.
- Entegrasyon: ilk poll `POST` kaydı; bilinmeyen agent'ın listede `poll`
  taşımasıyla görünmesi; broker mesajının poll üzerinden teslimi.
- Entegrasyon: `nextMs` bilmeyen (GET-only, beklemesiz) sahte agent ile sunucunun
  asgari aralık zorlaması sayesinde çökmemesi.
- Yük dumanı: `rust/tools/` altına küçük bir poll yük aracı; 10 bin eşzamanlı
  agent simülasyonunda sunucu bellek/rps raporu.
- Attach akışı: poll agent → attach → WS → PTY komut → detach → tekrar poll;
  TTL ile otomatik dönüş; upgrade zaman aşımı hatası; iki adminin eşzamanlı
  attach'ı; provision kaydının attach sırasında değişmemesi; sunucu yeniden
  başlatıldıktan sonra WS'teki agent'ın poll'a uzlaştırılması.
- Mevcut parity testleri: transport varsayılanı değiştiği için `ws` varsayılanını
  bekleyen testler poll'a göre güncellenir; `mixed_transports` poll agent'ının
  online görünmesini zaten bekliyor — kayıt sözleşmesi bunu sağlamalı.

## Uygulama sırası (özet)

1. Registry faz/next hesabı + birim testleri.
2. Server poll handler kısa poll + `nextMs`, heartbeat katlama.
3. Provisioning/agent varsayılanı poll; docs güncellemesi.
4. Emniyet valfi + drain + gözlemlenebilirlik.
5. Attach akışı (admin → reconfigure ws → TTL → poll).
6. Entegrasyon/yük testleri.

## Kendi verdiğim kararlar (gözden geçir)

- Varsayılan poll kısa poll; long-poll tamamen kaldırılır; eski agent'lara karşı
  sunucu tarafında asgari aralık zorlaması (en fazla `interval` kadar bekletme) kalır.
- Kayıt, ilk poll'da `POST /poll` gövdesiyle yapılır; heartbeat yalnızca geriye
  uyum endpoint'i olarak kalır (timer'lı döngü kaldırılır).
- Poll, broker `messages` alanını tüketir — varsayılan değişimi broker yolunu
  kıramaz.
- Faz, agent kimliğinden deterministik türetilir (kalıcı tablo yok); `nextMs`
  göreli; `section` bilgi amaçlı döner.
- Attach kalıcı değil: provision kaydı yazılmaz, WS `hello`'sunda baseline'a
  uzlaştırma yapılır. Attach URL'i kayıttan, yoksa poll peer IP'sinden türetilir.
- Attach iki yüzeyden de tetiklenir (admin CLI + web `/api/.../pty`); referans
  sayılır, TTL girdi ve çıktıyla yenilenir, mutlak üst sınır vardır.
- Mevcut filo otomatik göç etmez; açık `provision --transport poll` komutu.
- Offline eşiği `max(45 sn, 4 × interval)`.
- Sıcak yol: broker "bekleyen yok" negatif önbelleği; beacon modu sunucuda
  okunmaz (stealth agent tarafında); kimlik doğrulama redb lookup'ı olduğu gibi kalır.
- Stealth genişletmesi agent tarafında yapılır (sunucu planlamaz, agent rastgeleleştirir).
