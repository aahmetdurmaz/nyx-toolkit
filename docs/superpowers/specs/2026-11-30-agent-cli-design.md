# AI ajanları için makine-okunur CLI + skill — tasarım

Tarih: 2026-11-30
Durum: onaylandı (sohbet)

## Amaç

Nyx'yi bir AI kodlama ajanı (Claude Code vb.) doğrudan kullanabilsin: MCP
sunucusu yok, tek hareketli parça var — `nyx-admin`'in tek-atımlık `--json`
modu ve onu öğreten bir skill. Agent shell'den komut çalıştırır, tek bir JSON
zarfı alır, işine devam eder.

## Hedefler

- `nyx-admin --json <komut...>`: bağlanır, tek komutu çalıştırır, stdout'a tek
  JSON nesnesi yazar, çıkar. Etkileşimli konsola hiç girmez.
- Kararlı zarf: `{"ok":true,"data":{...}}` / `{"ok":false,"error":"...","code":"..."}`.
- `data`, sunucunun yanıtıdır (`type` ve `request` alanları çıkarılmış); şema
  sunucuyla aynı kalır, CLI onu yeniden yorumlamaz.
- Agent'ın ihtiyacı olan komutlar desteklenir: `list`, `run`, `all`, `tag`,
  `batch`, `task`, `download`, `downloads`, `download-status`, `provisioning`,
  `topics`, `history`, `pub`, `config`, `sessions`, ayrıca (kapılı) `uninstall`,
  `revoke`, `provision`, `enroll`.
- `run/all/tag --wait --timeout <sn>`: iş terminal duruma gelene kadar
  beklenir; sonuç `data.result` (tek görev) veya `data.rows` (batch) olarak gelir.
- Yıkıcı işlemler (uninstall, revoke, provision, enroll) yalnızca
  `--allow-destructive` ile çalışır; yoksa bağlantı bile kurulmadan
  `destructive-not-allowed` döner.
- Çıkış kodları: `0` başarı, `2` kullanım/unknown komut, `3` zaman aşımı,
  `4` bağlantı/kimlik, `1` sunucu/iş hatası.
- Skill `.claude/skills/nyx/SKILL.md`: tam komut listesi, zarf, hata kodları,
  yıkıcı işlem politikası ("insana sor"), tipik tarifler.

## Hedef dışı

- MCP sunucusu. Gerekirse aynı JSON sözleşmesinin üstüne sonradan ince bir
  sarmalayıcı olarak eklenir.
- Canlı PTY/attach'in agent tarafından sürülmesi. `use`/attach tek-atımlık
  modda `interactive-only` hatası verir; AI'nın ihtiyacı tek atımlık `run`.
- Sunucu tarafında yeni protokol. Mevcut `admin-*` çerçeveleri kullanılır.

## Anti-hedefler

- İnsan çıktısının (tablo/prompt/ANSI) JSON moduna sızması.
- Sessizce yetki yükseltme: yıkıcı komutun bayraksız çalışması.
- Sunucu yanıtını yeniden şekillendirip şema sapması yaratmak.

## Sözleşme

```
$ nyx-admin --server ws://127.0.0.1:8080 --identity ~/.ssh/nyx_admin --json list
{"ok":true,"data":{"agents":[{"id":"a1","transport":"poll","online":true,...}]}}

$ ... --json run a1 "hostname" --wait --timeout 30
{"ok":true,"data":{"task":7,"agent":"a1","result":{"state":"done","exitCode":0,"output":"..."}}}

$ ... --json uninstall a1
{"ok":false,"error":"destructive command requires --allow-destructive","code":"destructive-not-allowed"}
```

- `--json` verilmezse davranış eskisi gibi (etkileşimli).
- `--json` + komut yoksa kullanım hatası (2).
- `list` yanıtı `agents` alanını taşır; `run --wait` sonucu `result` içinde
  `state/exitCode/output`; batch beklemesi `rows` içinde satırlar.
- Zaman aşımı: `{"ok":false,"code":"timeout",...}`, çıkış 3. Görev sunucuda
  sürmeye devam eder; agent `task <id>` ile sonradan sorabilir.

## Kararlar

- Zarf ve `data` düz geçiş; CLI yalnızca `--wait` için ek alan ekler.
- Yıkıcı küme: `uninstall`, `revoke`, `provision`, `enroll`. `pub` yıkıcı
  sayılmaz (geri alınabilir bir mesaj).
- Varsayılan bekleme süresi 300 sn (sunucu görev zaman aşımıyla aynı).
- Hata `code` sözlüğü CLI'da sabit: `usage`, `unknown-command`,
  `interactive-only`, `destructive-not-allowed`, `connect-failed`,
  `auth-failed`, `timeout`, `server-error`, `unknown-agent`.
