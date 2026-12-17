# Admin client (nyx-admin)

Sunucunun yerel terminali yoktur. Operatör, ayrı `nyx-admin` ikilisiyle
sunucuya bağlanır; erişim yalnızca **SSH anahtarı** ile onaylanır.

## Model

```
nyx-admin ──WS /admin (SSH key challenge-response)──► nyx-server (ayrı admin portu) ◄──WS/HTTP── nyx-agent
```

Admin kanalı agent portunda **değildir**: `--admin-bind` (varsayılan
`127.0.0.1`) ve `--admin-port` (varsayılan `port+3`, yani `8083`) ile açılan
ayrı bir dinleyicidir. `--no-admin` ile tamamen kapatılabilir. Varsayılan
loopback bind dışarıya kapalıdır; uzaktan erişim SSH tüneli ya da ayrı bir
Cloudflare Access korumalı hostname ile yapılır.

```bash
# yerel/SSH tüneli üzerinden
nyx-admin --server ws://127.0.0.1:8083 --identity ~/.ssh/nyx_admin
# ssh -L 8083:127.0.0.1:8083 kullanici@sunucu
```

- Agent'lar paylaşılan token ile bağlanır (değişmedi).
- Admin, ed25519 OpenSSH anahtarıyla kimlik doğrular; token kullanmaz.
- Sunucu, `--admin-keys <dosya>` ile verilen `authorized_keys` benzeri
  listedeki anahtarları kabul eder. Dosya boşsa veya ed25519 dışı anahtar
  içeriyorsa sunucu başlamaz.

## Kimlik doğrulama akışı

1. Admin `/admin` WebSocket'ini açar.
2. Sunucu tek kullanımlık 32 baytlık `nonce` gönderir
   (`{"type":"admin-challenge","nonce":"<base64>"}`), 10 sn bekler.
3. Admin `nonce`'u özel anahtarıyla imzalar ve gönderir:

   ```json
   {"type":"admin-auth","public_key":"ssh-ed25519 AAAA...","signature":"<base64>"}
   ```

4. Sunucu açık anahtarın listede olduğunu ve imzanın geçerli olduğunu
   doğrular; `admin-auth-ok` döner. Aksi halde `admin-auth-failed` ve bağlantı
   kapanır.
5. Replay koruması: nonce bağlantı başına üretilir, süre dolunca geçersizdir.

## Admin protokolü (JSON metin çerçeveleri)

| İstek | Yanıt |
|---|---|
| `admin-list` | `admin-list-result {agents:[{id,host,user,os,tags,transport,online}]}` |
| `admin-run {agent,cmd}` | `admin-run-result {task,agent}` |
| `admin-batch {target:"all"\|"tag",tag?,cmd}` | `admin-batch-result {batch,agents}` |
| `admin-batch-summary {batch}` | `admin-batch-summary-result {rows:[...]}` |
| `admin-attach {agent}` | `admin-attach-result` |
| `admin-detach` | `admin-detach-result` |
| `admin-pty-in {agent,data}` | — |
| `admin-pty-resize {agent,cols,rows}` | — |
| `admin-reset {agent}` | `admin-reset-result` |
| — | `admin-pty-out {data}` (yalnızca o admin'in attach ettiği agent) |
| — | `admin-error {error}` |

Sunucu tarafında agent'lara giden `task` / `pty-in` / `pty-resize` /
`pty-close` çerçeveleri değişmedi; admin protokolü ayrı bir katmandır.

## Anahtar hazırlığı

```bash
ssh-keygen -t ed25519 -f ~/.ssh/nyx_admin -C "nyx admin"
# sunucuya yetkili anahtar dosyası:
cp ~/.ssh/nyx_admin.pub authorized_keys   # tek satır, açık anahtar
```

```bash
nyx-server --token <t> --admin-keys ./authorized_keys
nyx-admin  --server ws://<sunucu>:8080 --identity ~/.ssh/nyx_admin
```

## Sınırlar

- TLS yok: hem agent hem admin kanalı düz metin taşır (LAN kullanımı).
  Yönetici imzası anahtar sızdırmaz ama trafik dinlenebilir.
- Şifreli özel anahtarlar desteklenmez (agent'sız, parolasız anahtar).
- Aynı anda birden çok admin bağlanabilir; her biri kendi `attach` durumunu
  taşır. PTY çıktısı yalnızca ilgili admin'e gider.
