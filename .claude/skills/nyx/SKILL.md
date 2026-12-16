---
name: nyx
description: Operate a nyx fleet through the nyx-admin one-shot JSON CLI — list agents, run commands, wait for results, download files, publish messages. Use when the user asks to run something on a managed machine, inspect the fleet, or collect task output.
---

# nyx (filo kontrolü)

`nyx-admin` ile sunucuya bağlanırsın; **her çağrı tek komut çalıştırır ve
stdout'a tek bir JSON zarfı yazar.** Etkileşimli konsola girme.

## Ön koşullar

- `nyx-admin` PATH'te olmalı (yoksa `rust/target/release/nyx-admin`).
- Sunucu adresi: `--server ws://HOST:PORT` (genelde 8080).
- Operatör anahtarı: `--identity /yol/id_ed25519` (yoksa `~/.ssh/id_ed25519`).
- **Bayraklar komuttan ÖNCE gelir** (clap trailing args):
  `nyx-admin --server … --identity … --json --wait --timeout 60 run a1 "hostname"`

## Zarf sözleşmesi

Başarı: `{"ok":true,"data":{…}}` — `data` sunucunun yanıtıdır.
Hata:   `{"ok":false,"error":"…","code":"…"}`.

`stdout` her zaman tek satırdır; tanılama `stderr`'e gider. `jq` ile ayıkla:

```bash
out=$(nyx-admin --server "$NYX_SERVER" --identity "$NYX_KEY" --json list)
echo "$out" | jq -r '.data.agents[] | [.id,.host,.transport,.online] | @tsv'
```

## Komutlar

| Komut | Ne yapar | `--wait` |
|---|---|---|
| `list` | filo listesi (`data.agents`) | — |
| `run <id\|n> "<komut>"` | tek agent'ta komut | `data.result` (`state`, `exitCode`, `output`) |
| `all "<komut>"` | tüm filo | `data.rows` |
| `tag <etiket> "<komut>"` | etiketli agent'lar | `data.rows` |
| `batch <id>` | batch özeti | — |
| `task <id>` | görev durumu/sonucu | — |
| `download <id\|n> <yol> [chunk=…]` | dosya indirme | — |
| `downloads` / `download-status <id>` | indirme listesi/durumu | — |
| `provisioning` | provisioning kayıtları | — |
| `topics` / `history <topic> [n]` / `pub <topic> <mesaj\|json>` | broker | — |
| `config <id\|n>` | agent yapılandırması | — |
| `sessions` | oturumlar | — |
| ⚠ `uninstall` / `revoke` / `provision` / `enroll` | yıkıcı | — |

`<id|n>`: agent kimliği ya da listedeki 1 tabanlı sıra numarası.

## Bekleme

`--wait --timeout <sn>` (varsayılan 300) yalnızca `run`/`all`/`tag` ile:

- `run`: terminal duruma kadar `admin-task` yoklanır → `data.result`.
- `all`/`tag`: tüm satırlar terminal olana kadar → `data.rows`.
- Süre dolarsa `exit 3`, `code: "timeout"`; görev sunucuda **sürmeye devam
  eder**. `task <id>` ile sonradan sor.

## Çıkış kodları ve hata kodları

`0` başarı · `1` sunucu/iş hatası · `2` kullanım · `3` zaman aşımı · `4` bağlantı/kimlik

`code`: `usage`, `unknown-command`, `interactive-only`, `unknown-agent`,
`destructive-not-allowed`, `connect-failed`, `auth-failed`, `timeout`,
`server-error`.

- `unknown-agent` → `list` ile kimliği doğrula; sıra numarası eskiyebilir.
- `timeout` → görev sürüyor olabilir; `task <id>` ile tekrar sor, komutu
  **yeniden çalıştırma**.
- `auth-failed` → anahtar yetkili değil; kullanıcıya sor.

## Yıkıcı işlem politikası (önemli)

`uninstall`, `revoke`, `provision`, `enroll` geri alınamaz ya da filoyu
etkiler. Bu komutları **yalnızca kullanıcı açıkça istediyse** ve **onay
aldıktan sonra** `--allow-destructive` ile çalıştır. Onay yoksa dur ve sor.
`provision all …` tüm filoyu taşır; tek başına karar verme.

## Tarifler

```bash
# 1) bul
nyx-admin … --json list | jq -r '.data.agents[] | select(.online) | .id'

# 2) çalıştır ve sonucu al
nyx-admin … --json --wait --timeout 60 run a1 "uname -a"
# → .data.result.output / .data.result.exitCode

# 3) çıktı büyükse kes
nyx-admin … --json --wait run a1 "tail -n 200 /var/log/syslog" | jq -r '.data.result.output'

# 4) tüm filoya tek komut
nyx-admin … --json --wait --timeout 120 all "uptime" | jq -r '.data.rows[] | [.agent,.state,.output] | @tsv'

# 5) yeniden başlatma gibi uzun iş: önce --wait'siz başlat, sonra sor
nyx-admin … --json run a1 "systemctl restart app"
# → {"ok":true,"data":{"task":7,...}}
nyx-admin … --json task 7
```

## Yapma

- `--json` olmadan çağırma (etkileşimli konsol açar, asılı kalır).
- Bayrakları komuttan sonra verme (`run a1 … --wait` yanlış).
- `use`/attach denemesi: `interactive-only` döner; AI'ya canlı PTY gerekmez.
- Aynı komutu timeout'tan sonra körlemesine yeniden çalıştırma.
- Yıkıcı komutu `--allow-destructive` ile onaysız çalıştırma.
