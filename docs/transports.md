# Taşıma protokolleri

Agent çerçeveleri (JSON) taşıyıcıdan bağımsızdır; `nyx-transport` katmanı
çerçeveyi taşıyıcıya uyarlar, parçalama/birleştirme yapar. Çerçeve sözleşmesi
ve parçalayıcı tüm taşımalarda ortaktır.

## Durum

| Taşıma | Yön | Durum | Not |
|---|---|---|---|
| `http-poll` | HTTP poll | **varsayılan** | sunucu tempolu `nextMs`; `/poll` + `/result` |
| `ws` | WebSocket push | çalışıyor | operatör talebiyle (attach) veya `--transport ws` |
| `tcp` | Ham TCP + Noise | çalışıyor | tek soket, PTY + dosya + görev; `--tcp-port` ile açılır |
| `dns` | UDP + TXT | çalışıyor | görev/sonuç; PTY yok |
| `smtp-imap` | SMTP gönder + IMAP oku | çalışıyor | posta kutusu tabanlı |
| `smtp-pop` | SMTP gönder + POP3 oku | çalışıyor | posta kutusu tabanlı |

Admin kanalı ayrı bir WS kanalıdır (`--admin-bind`/`--admin-port`, varsayılan
`127.0.0.1:8083`, yolu `/admin`); agent portunda artık yoktur. Bu tablo
agent↔server taşımaları içindir.

## Seçim

Öncelik sırası:

1. **Gateway provisioning** (`--gateway`): sunucu agent'a taşıma ve tüm
   endpoint'leri verir (`poll`, `ws`, `dns`, `mail`). Sunucunun varsayılanı
   `poll`'dur (`[server] default_transport`, `--default-transport`).
2. Elle bayraklar: `--server`, `--transport`, `--dns-server`, `--mail-*`.
3. Boşsa `poll`.

```powershell
# Poll (varsayılan)
nyx-agent.exe --gateway 10.0.0.5:8081 --enroll <t> --server-pubkey <hex>

# Elle poll
nyx-agent.exe --server http://10.0.0.5:8080 --token <t> --id a1

# Elle WS (kalıcı push isteyen az sayıda agent için)
nyx-agent.exe --server ws://10.0.0.5:8080 --token <t> --id a1 --transport ws

# Elle TCP (sunucuda --tcp-port açık olmalı; port verilmezse port+4)
nyx-agent.exe --server 10.0.0.5:8084 --token <t> --id a1 --transport tcp

# Elle DNS
nyx-agent.exe --server ws://10.0.0.5:8080 --token <t> --id a1 `
             --transport dns --dns-server 10.0.0.5:5353

# Elle mail
nyx-agent.exe --server ws://10.0.0.5:8080 --token <t> --id a1 --transport mail `
  --mail-smtp 10.0.0.5:25 --mail-read imap://10.0.0.5:143 `
  --mail-user nyx --mail-pass "..." --mail-address agent1@nyx.local `
  --mail-server-address server@nyx.local
```

`TransportKind::parse` değerleri: `ws`, `http`/`http-poll`, `dns`/`dns-txt`,
`smtp-imap`/`mail`, `smtp-pop`/`pop`.

---

## WS (push)

- Varsayılan değildir: WS, operatörün **canlı terminal** istediği tek bir agent'a
  geçici olarak açılır (aşağıdaki "Talep üzerine WS" bölümü) veya agent
  `--transport ws` / `transport=ws` ile kalıcı olarak WS'e sabitlenir.
- Agent `/` üzerinde WebSocket açar; hello sonrası sunucu push eder.
- PTY (canlı terminal) yalnızca bu taşımada çalışır.
- Provision kaydı `poll` olan bir agent WS hello'su atarsa (attach bittikten ya
  da sunucu çöktükten sonra kalan soket), sunucu onu reconfigure ile poll'a
  geri gönderir.

## TCP (ham, Noise)

- Sunucu `--tcp-port <port>` verilince (ya da `[server] tcp_port = <port>`) ham
  TCP dinleyicisi açar. Port verilmezse hiç açılmaz; `0` = boş port.
- Agent `--transport tcp --server host:port` ile bağlanır. Bağlantı Noise XK
  el sıkışmasıyla kurulur (gateway ile aynı desen, sunucunun Noise anahtarıyla
  pinlenir) ve tüm çerçeveler tek soket üzerinden şifreli akar.
- Kareler `[kind u8][body]` olarak şifrelenir: `0` metin, `1` Nyx binary bundle,
  `2` ping, `3` pong, `4` kapat. WebSocket'teki tüm yetenekler (PTY, dosya
  indirme, reconfigure) vardır.
- Agent `--gateway` ile provision edilirse `tcpServer` alanı config'e gelir ve
  `transport = "tcp"` seçilebilir.
- Cloudflare Tunnel gibi yalnızca HTTP/WS taşıyan tüneller bu ham TCP'yi taşımaz;
  tünelden geçecekseniz `--tcp-only` + poll/ws kullanın.

## `--tcp-only`

Tüm UDP dinleyicilerini kapatır (DNS tüneli ve beacon) ve agent config'den
UDP endpoint'lerini çıkarır (`dnsServer: null`, `beacon.server: null`).
Sunucuda tek bir UDP soketi bile açılmaz; her şey TCP üzerinden (HTTP poll,
WS veya ham TCP) akar. Cloudflare Tunnel gibi yalnızca TCP tünelleri için:

```powershell
nyx-server.exe --config nyx.toml --tcp-only
```

## HTTP poll (varsayılan, pull)

- `POST /poll?agent=<id>`: ilk istek hello gövdesini taşır ve agent'ı kaydeder.
- Sonraki poll'lar gövdesiz `GET /poll?agent=<id>`.
- Sunucu cevabı `tasks`, `ptyIn`, `control`, `messages` ve **`nextMs`**,
  `section` alanlarını taşır. Agent `nextMs` kadar bekleyip tekrar sorar;
  tempo tamamen sunucudadır.
- Sunucu her agent'a periyot içinde deterministik bir faz (section) atar, böylece
  on binlerce agent aynı saniyeye vurmaz. İş dönerse cevap hızlı tur
  (`drain_ms`) ister; saniyelik poll sayısı `max_rps`'i aşarsa `nextMs`
  dört kata kadar uzar (emniyet valfi).
- `nextMs` bilmeyen eski agent'lar hemen tekrar sorar; sunucu agent başına
  `min_next_ms` asgari aralığını uygulayarak kendini korur.
- `POST /result`: agent görev sonucunu/çıktısını gönderir.
- `POST /heartbeat`: eski agent'lar için kalır; yeni agent'ta ayrı heartbeat
  döngüsü yoktur (poll canlılık kanıtıdır).

```toml
[poll]
interval_secs = 5      # poll periyodu
sections = 5           # periyot içindeki zaman dilimi sayısı
min_next_ms = 200      # aynı agent'tan iki poll arası asgari boşluk
drain_ms = 750         # iş dönerken hızlı tur
jitter_ms = 250        # hızlı turda dağıtım jitter'ı
max_rps = 5000         # emniyet valfi eşiği
attach_ttl_secs = 300  # canlı WS oturumunun boşta ömrü
attach_max_secs = 7200 # canlı WS oturumunun mutlak ömrü
```

Beacon modu `stealth` olan agent'lar `nextMs`'i kendi taraflarında 1–4 kat
rastgele genişletir; sunucu onları planlamaz.

## Talep üzerine WS (attach)

Agent'lar poll'da kalırken operatör tek bir agent'a canlı terminal açabilir:

1. Admin `use <n|id>` (ya da web panelinde canlı terminal) attach başlatır.
2. Sunucu agent'ın bir sonraki poll cevabına `reconfigure` (transport `ws`)
   çerçevesi koyar — en kötü bir poll aralığı gecikme.
3. Agent WS'e geçer, admin oturumu PTY moduna geçer.
4. Operatör ayrılınca, boşta `attach_ttl_secs` dolunca veya
   `attach_max_secs` sınırında sunucu agent'ı poll'a geri gönderir.
   Aynı agent'a bakan birden çok admin varsa yalnızca **son** admin ayrılınca
   düşer.

Attach provisioning kaydını **değiştirmez**: `ws`'i bilerek seçmiş bir agent
poll'a ezilmez, sunucu çökmesi agent'ı kalıcı WS'te bırakmaz.

## Toplu taşıma göçü

`default_transport` yalnızca kaydı olmayan agent'ları etkiler; mevcut kayıtlar
kendiliğinden taşınmaz. Filo genelinde geçiş:

```
nyx-admin> provision all poll
provisioned 12 agents -> poll
```

Tekil kayıt için `provision <n|id> <taşıma>` aynen çalışır.

## DNS tüneli

İki katman gizlilik:

1. Sorgu adında agent id'si **yok**; onun yerine rastgele, opak bir yönlendirme
   etiketi kullanılır. Son ek `[server] dns_suffix` ile değiştirilir.
2. Her çerçeve, agent'ın taşıma anahtarıyla **XChaCha20-Poly1305** ile
   mühürlenir (taze nonce), sonra base32 parçalara bölünür. Dinleyen taraf
   yalnızca rastgele görünen etiketler ve şifreli metin görür.

Ad biçimi:

```
agent -> server:  s.<frame-id>.<seq>.<total>.<base32-chunk>.<opaque-label>.<suffix>
agent -> server:  p.<opaque-label>.<suffix>          (poll)
server -> agent:  TXT kaydında en çok 5 satır, satır başına ~150 bayt
```

- Parça boyu 35 bayt; çerçeve en çok 128 parça.
- Her poll sorgusu agent'ı canlı işaretler (offline eşiği `[poll]` aralığından
  türetilir, en az 45 sn).
- Tekrarlar yok sayılır (parçalar yeniden gönderilebilir).
- **Sınır:** PTY DNS üzerinden taşınmaz; görev çıktısı 8 MB sınırı geçerlidir.

```toml
[server]
dns_bind = "0.0.0.0"
dns_port = 5353
dns_suffix = "nyxt"     # kampanya başına değiştirin
```

## Posta taşımaları (store-and-forward)

İki taraf da aynı posta sunucusunu kullanır; agent mesajı gönderir, gelen
kutusunu okur.

- **Gönderim:** SMTP (`MAIL FROM`, `RCPT TO`, `DATA`).
- **Alım:** IMAP (`FETCH`, `STORE \Deleted`, `EXPUNGE`) veya POP3 (`RETR`,
  `DELE`).
- Gövde `NYXF1|...` parça satırları taşır; aynı `nyx-transport` parçalayıcısı
  kullanılır.
- Kimlik doğrulama: agent token'ı çerçeve içinde; SMTP/IMAP kimlik bilgileri
  yalnızca taşıyıcı içindir.
- PTY kapsam dışı.

Sunucu tarafı:

```toml
[mail]
smtp = "127.0.0.1:25"
read = "imap://127.0.0.1:143"     # veya pop://127.0.0.1:110
user = "nyx"
pass = "..."
address = "server@nyx.local"
agent_imap = "imap://127.0.0.1:143"
agent_pop = "pop://127.0.0.1:110"
```

Testlerde `nyx-mail::mock` ile yerel mock SMTP/IMAP/POP sunucuları kullanılır;
gerçek posta sunucusu olmadan protokol akışı doğrulanır.

---

## Mesh ile ilişki

Mesh bir taşıma değil, sunucular arası katmandır. Agent tek bir node ile
konuşur; node'lar kendi aralarında:

- kimlik/oturum bilgisini paylaşır (agent herhangi bir node'a bağlanabilir),
- komut ve sonuçları proxy'ler,
- dosya indirmeyi node'lara **parçalayarak** dağıtır (her parça BLAKE3,
  dosya BLAKE3+SHA-256 ile doğrulanır),
- stealth modunda kanalı node'lar arasında döndürür.

Ayrıntı: [kullanim.md](kullanim.md#10-mesh).