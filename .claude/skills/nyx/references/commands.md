# nyx-admin `--json` komut referansı

Her komut tek bir `admin-*` çerçevesi gönderir; `data` sunucunun yanıtıdır.
Aşağıda örnek komut ve tipik `data` şekli var (alanlar sunucu sürümüyle
birebir aynıdır).

## list

```
nyx-admin --server ws://127.0.0.1:8080 --identity ~/.ssh/nyx_admin --json list
{"ok":true,"data":{"agents":[{"id":"a1","host":"web1","user":"root","os":"linux","tags":[],"transport":"poll","online":true,"beacon":false,"beaconMode":"periodic","beaconSecs":60,"section":2}]}}
```

## run (tek atım)

```
… --json run a1 "hostname"
{"ok":true,"data":{"task":7,"agent":"a1"}}
```

## run --wait

```
… --json --wait --timeout 60 run a1 "hostname"
{"ok":true,"data":{"task":7,"agent":"a1","result":{"task":7,"agent":"a1","state":"done","exitCode":0,"output":"web1\n"}}}
```

`state` ∈ `queued|running|done|error|timeout|unknown`. `exitCode` yoksa
`null` olabilir (`-` değil; JSON'da sayı ya da null).

## all / tag --wait

```
… --json --wait --timeout 120 tag web "uptime"
{"ok":true,"data":{"batch":3,"agents":4,"rows":[{"agent_id":"a1","state":"done","exit_code":0,"output":"…"}]}}
```

`batch` yoksa (`null`) filtre hiçbir agent'a uymamıştır; `rows` boş döner.

## batch <id>

```
… --json batch 3
{"ok":true,"data":{"rows":[…]}}
```

## task <id>

```
… --json task 7
{"ok":true,"data":{"task":7,"agent":"a1","cmd":"hostname","state":"done","exitCode":0,"output":"web1\n"}}
```

## download / downloads / download-status

```
… --json download a1 "/var/log/app.log" chunk=8192
… --json downloads
… --json download-status 2
```

## provisioning / config / sessions

```
… --json provisioning
{"ok":true,"data":{"agents":[{"agent":"a1","configured":true,"transport":"poll","updatedAt":1796039605808}]}}

… --json config a1
… --json sessions
```

## broker: topics / history / pub

```
… --json topics
… --json history ops 20
… --json pub ops '{"cmd":"whoami"}'
… --json pub ops "whoami"          # düz metin → {"cmd":"whoami"}
```

## Yıkıcı (yalnızca onay + `--allow-destructive`)

```
… --json --allow-destructive uninstall a1
… --json --allow-destructive revoke a1
… --json --allow-destructive provision a1 poll
… --json --allow-destructive provision all poll
… --json --allow-destructive enroll 3600 5
```
