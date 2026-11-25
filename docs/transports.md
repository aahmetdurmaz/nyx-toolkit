# Taşıma protokolleri

Ajan çerçeveleri (JSON) taşıyıcıdan bağımsızdır; `c2-transport` katmanı
çerçeveyi taşıyıcıya uyarlar, parçalama/birleştirme yapar.

## Durum

| Taşıma | Yön | Durum | Not |
|---|---|---|---|
| `ws` | WS push | çalışıyor | varsayılan; kopmada pull'a düşer |
| `http-poll` | HTTP long-poll | çalışıyor | `/poll` 25 sn tutma, `/result` |
| `dns` | UDP + TXT | çalışıyor (v1) | görev/sonuç; PTY yok |
| `smtp-imap` | SMTP gönder + IMAP oku | planlandı | posta kutusu tabanlı |
| `smtp-pop` | SMTP gönder + POP3 oku | planlandı | posta kutusu tabanlı |

Admin kanalı (`/admin`) SSH anahtarıyla WS üzerinden çalışır; bu tablo
agent↔server taşımaları içindir.

## Seçim

```bash
# server: DNS ingress'i aç
c2-server --token t --admin-keys keys --dns-port 5353

# agent: yalnızca DNS
c2-agent --server ws://127.0.0.1:8080 --token t --id a1 \
         --transport dns --dns-server 127.0.0.1:5353
```

`--transport` şu an `ws` (varsayılan) ve `dns` kabul eder; `http-poll` WS
başarısız olunca otomatik devreye girer. Sıralı fallback listesi altyapısı
`TransportKind::parse_list` ile hazırdır.

## DNS tüneli (v1)

- **Agent → server:** her çerçeve 35 baytlık parçalara bölünür, base32
  etiketlerle sorgu adına gömülür:
  `s.<frame-id>.<seq>.<total>.<chunk>.<agent>.c2t`
  Server parçaları birleştirir, JSON'u çözer (hello/done).
- **Server → agent:** agent `p.<agent>.c2t` TXT sorgusu gönderir; server
  kuyruğundaki çerçeveleri `C2F1|...` parça satırları hâlinde TXT
  kayıtlarında (poll başına en çok 5 satır) döndürür. Agent
  `c2-transport::Reassembler` ile birleştirir.
- Her sorgu agent'ı canlı işaretler (45 sn offline eşiği).
- Çerçeve boyu: en çok 64 parça; UDP 1500 bayt sınırı içinde.
- **Sınır:** v1'de PTY (canlı oturum) DNS üzerinden taşınmaz; `use` için WS
  gerekir. Görev çıktısı 8 MB sınırı aynen geçerlidir.
- Tekrar: agent her parçayı iki kez gönderir; server tekrarları yok sayar.

## Posta taşımaları (planlanan tasarım)

Store-and-forward: iki taraf da aynı posta sunucusunu kullanır.

- **Gönderim:** SMTP (`MAIL FROM`, `RCPT TO`, `DATA`; konu `C2 <frame-id>`).
- **Alım:** IMAP (`FETCH`, `STORE \Deleted` + `EXPUNGE`) veya POP3
  (`RETR`, `DELE`); her mesaj gövdesinde `C2F1|...` parça satırları.
- Konfigürasyon (env/CLI): `smtp_host/port/user/pass`,
  `imap_host/port/user/pass` (veya `pop_host/...`), `mailbox`,
  `peer_address` (karşı tarafın adresi).
- Kimlik doğrulama: mevcut agent token'ı çerçeve içinde; SMTP/IMAP kimlik
  bilgileri yalnızca taşıyıcı içindir.
- Aynı `c2-transport` parçalayıcısı kullanılır; PTY yine kapsam dışı.
- Test: yerel mock SMTP/IMAP/POP sunucuları ile birim/e2e; gerçek posta
  sunucusu olmadan da protokol akışı doğrulanır.
