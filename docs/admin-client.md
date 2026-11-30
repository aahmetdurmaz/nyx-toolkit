# Admin client (c2-admin)

Sunucunun yerel terminali yoktur. Operatör, ayrı `c2-admin` ikilisiyle
sunucuya bağlanır; erişim yalnızca **SSH anahtarı** ile onaylanır.

## Model

```
c2-admin ──WS /admin (SSH key challenge-response)──► c2-server ◄──WS/HTTP── c2-agent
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
ssh-keygen -t ed25519 -f ~/.ssh/c2_admin -C "c2 admin"
# sunucuya yetkili anahtar dosyası:
cp ~/.ssh/c2_admin.pub authorized_keys   # tek satır, açık anahtar
```

```bash
c2-server --token <t> --admin-keys ./authorized_keys
c2-admin  --server ws://<sunucu>:8080 --identity ~/.ssh/c2_admin
```

## Sınırlar

- TLS yok: hem agent hem admin kanalı düz metin taşır (LAN kullanımı).
  Yönetici imzası anahtar sızdırmaz ama trafik dinlenebilir.
- Şifreli özel anahtarlar desteklenmez (agent'sız, parolasız anahtar).
- Aynı anda birden çok admin bağlanabilir; her biri kendi `attach` durumunu
  taşır. PTY çıktısı yalnızca ilgili admin'e gider.
