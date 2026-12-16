# HTTP / WebSocket API

Operatör API'si UI ile **aynı dinleyicide** çalışır (varsayılan
`http://127.0.0.1:8082`). Erişim `[ui] token` bearer'ı ile korunur.

```bash
UI=http://127.0.0.1:8082
AUTH="Authorization: Bearer <ui-token>"
```

PowerShell:

```powershell
$ui  = "http://127.0.0.1:8082"
$h   = @{ Authorization = "Bearer <ui-token>" }
function Get-Nyx($p)  { Invoke-RestMethod "$ui$p" -Headers $h }
function Post-Nyx($p,$b) { Invoke-RestMethod -Method Post "$ui$p" -Headers $h `
                          -ContentType application/json -Body ($b | ConvertTo-Json -Depth 6) }
```

---

## Uçlar

| Metot | Yol | Gövde / parametre | Dönüş |
|---|---|---|---|
| GET | `/api/health` | — | `{ok, agents, downloads, pollRps, attaches}` |
| GET | `/api/agents` | — | `{agents:[...]}` (JSON satırında `section` de var) |
| POST | `/api/agents/{id}/run` | `{cmd, timeoutMs?}` | `{task, agent}` |
| GET | `/api/tasks/{id}` | — | `{task, agent, cmd, state, exitCode, output}` |
| POST | `/api/agents/{id}/tags` | `{tags:["a","b"]}` | `{ok}` |
| POST | `/api/agents/{id}/beacon` | `{mode:"periodic"\|"stealth", intervalSec}` | `{ok}` |
| POST | `/api/agents/{id}/reconfigure` | `{transport:"poll"\|"ws"\|"dns"\|"mail"}` | `{ok}` |
| POST | `/api/agents/{id}/revoke` | — | kimliği iptal eder |
| POST | `/api/agents/{id}/uninstall` | — | agent'ı kaldırır |
| GET | `/api/agents/{id}/pty?token=<ui>` | WebSocket | canlı PTY (poll agent'ı önce WS'e yükseltir) |
| POST | `/api/batch` | `{cmd, target?:"all", tag?}` | `{batch, agents}` |
| GET | `/api/batches/{id}` | — | `{rows:[...]}` |
| GET | `/api/downloads` | — | `{downloads:[...]}` |
| POST | `/api/downloads` | `{agent, path, chunkSize?, intervalMs?, windowMs?, compressLevel?, compressBlock?, compressDelayMs?}` | indirme bilgisi |
| GET | `/api/downloads/{id}` | — | durum + hash'ler |
| GET | `/api/provisioning` | — | provisioning kayıtları |
| GET | `/api/sessions` | — | aktif oturumlar |
| DELETE | `/api/sessions/{agent}` | — | oturumu düşür |
| GET | `/api/identities` | — | kayıtlı agent kimlikleri |
| POST | `/api/enrollments` | `{ttl?, uses?}` | token + bootstrap komutları |
| GET | `/api/mesh` | — | mesh node görünümü |
| POST | `/api/mesh/{node}/run` | `{cmd}` | uzak node'da görev |
| GET | `/api/mesh/{node}/tasks/{id}` | — | uzak görev sonucu |
| GET | `/api/topics` | — | konular |
| POST | `/api/topics/{topic}/publish` | `{cmd?, payload?}` | yayın |
| GET | `/api/topics/{topic}/messages` | — | mesajlar |
| POST | `/api/agents/{id}/subscribe` | `{topic}` | abonelik |
| GET | `/api/agents/{id}/subscriptions` | — | abonelikler |

Agent tarafındaki bearer ayrıdır: paylaşılan `[server] token` ya da her agent'a
özel oturum token'ı (`X-Nyx-Agent: <id>` başlığıyla). Operatör API'sinde bunu
kullanmayın.

---

## Örnekler

### Agent listesi

```bash
curl -s -H "$AUTH" $UI/api/agents | jq '.agents[] | {id,host,user,transport,online,section}'
```

### Komut çalıştır ve sonucu bekle

```bash
TASK=$(curl -s -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"cmd":"hostname","timeoutMs":15000}' \
  $UI/api/agents/<id>/run | jq -r .task)

curl -s -H "$AUTH" $UI/api/tasks/$TASK | jq
```

`state`: `queued` → `sent` → `done` / `failed` / `timeout` / `unknown`.
Çıktı 8 MB ile kırpılır.

### Toplu komut

```bash
# tüm filo
curl -s -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"cmd":"uptime","target":"all"}' $UI/api/batch

# bir tag
curl -s -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"cmd":"systemctl is-active nginx","tag":"web"}' $UI/api/batch

# özet
curl -s -H "$AUTH" $UI/api/batches/<batch-id> | jq
```

### Beacon

```bash
curl -s -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"mode":"stealth","intervalSec":90}' $UI/api/agents/<id>/beacon
```

`periodic`: sabit aralık. `stealth`: her ping'te rastgele gecikme; düzenli
trafik ritmi oluşmaz. Beacon yalnızca kanal yokken gönderilir.

### Dosya indirme

```bash
curl -s -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"agent":"<id>","path":"C:/logs/app.log","chunkSize":8192,"intervalMs":50}' \
  $UI/api/downloads

curl -s -H "$AUTH" $UI/api/downloads/<download-id> | jq \
  '{state,chunksReceived,chunksTotal,chunksVerified,savedPath,error}'
```

- Parçalar agent'tan gelir; her parça BLAKE3 ile, dosya sonunda BLAKE3 + SHA-256
  ile doğrulanır.
- Mesh açıksa parçalar node'lara dağıtılır, `head` node'da birleştirilir.
- `savedPath`: sunucudaki son dosya (`downloads_dir` altında).

### Enrollment

```bash
curl -s -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"ttl":3600,"uses":1}' $UI/api/enrollments | jq
```

Dönen alanlar:

```json
{
  "token": "...",
  "ttl": 3600,
  "uses": 1,
  "gateway": "10.0.0.5:8081",
  "serverPubkey": "<64 hex>",
  "command": "nyx-agent.exe --gateway ... --enroll ... --server-pubkey ...",
  "stageUrl": "http://10.0.0.5:8080/stage/<token>",
  "bootstrapWindows": "powershell ...",
  "bootstrapLinux": "python3 ... memfd ..."
}
```

### Mesh üzerinden komut

```bash
curl -s -H "$AUTH" $UI/api/mesh | jq
curl -s -H "$AUTH" -H 'Content-Type: application/json' \
  -d '{"cmd":"whoami"}' $UI/api/mesh/lab-2/run
curl -s -H "$AUTH" $UI/api/mesh/lab-2/tasks/<task>
```

### Canlı terminal (PTY)

```
ws://127.0.0.1:8082/api/agents/<id>/pty?token=<ui-token>
```

Çerçeveler JSON'dur:

```json
{"type":"pty-in","data":"<base64>"}
{"type":"pty-resize","cols":120,"rows":32}
{"type":"pty-out","data":"<base64>"}
```

UI'daki **Console** bu uç noktayı kullanır (xterm.js). PTY yalnızca WS
taşımasında çalışır; poll (veya dns/mail değil, poll) agent'ında uç nokta önce
WS attach'i başlatır ve agent'ın bağlanmasını bekler (en kötü ~2 poll aralığı).
Zaman aşımında `400 {"error":"attach-timeout"}` döner.

---

## Admin protokolü (`nyx-admin`)

`nyx-admin` ayrı bir WS kanalı (`/admin`) kullanır ve ed25519 anahtarıyla
kimlik doğrular. Çerçeve adları ve akış: [admin-client.md](admin-client.md).

Özet: `admin-list`, `admin-run`, `admin-batch`, `admin-batch-summary`,
`admin-attach`, `admin-pty-in`, `admin-pty-resize`, `admin-reset`,
`admin-detach`.

---

## Hata biçimi

Hatalar düz metin gövde + uygun HTTP kodu döner:

```json
{"error":"no such agent"}
```

401: eksik/yanlış bearer. 404: bilinmeyen agent/görev/indirme. 400: doğrulama
hatası (ör. `mode must be periodic or stealth`).
---

## AI ajanları için `nyx-admin --json`

REST API'nin yanında, bir AI ajanının shell'den kullanması için tek-atımlık
bir yol var: `nyx-admin --json <komut>`. Bağlanır, tek komut çalıştırır,
stdout'a tek JSON zarfı yazar ve çıkar.

```bash
nyx-admin --server ws://127.0.0.1:8080 --identity ~/.ssh/nyx_admin --json list
# {"ok":true,"data":{"agents":[...]}}

nyx-admin … --json --wait --timeout 60 run a1 "hostname"
# {"ok":true,"data":{"task":7,"agent":"a1","result":{"state":"done","exitCode":0,"output":"..."}}}
```

- Zarf: `{"ok":true,"data":…}` / `{"ok":false,"error":…,"code":…}`.
- Çıkış kodları: 0 başarı, 1 sunucu/iş hatası, 2 kullanım, 3 zaman aşımı,
  4 bağlantı/kimlik.
- Yıkıcı komutlar (`uninstall`, `revoke`, `provision`, `enroll`)
  `--allow-destructive` ister.
- Bayraklar komuttan **önce** gelir.
- Agent tarafındaki rehber: [`.claude/skills/nyx/SKILL.md`](../.claude/skills/nyx/SKILL.md)
