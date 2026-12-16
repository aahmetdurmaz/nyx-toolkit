# nyx-winmap — Windows'ta bellekten çalıştırma

`nyx-winmap`, bir Windows PE'yi **diske yazmadan** kendi sürecinde map edip
çalıştıran küçük bir map loader'dır. `nyx-agent.exe` bununla tamamen bellekte
çalışır; Tokio/Rust dahil.

Kaynak: `rust/tools/winmap/loader.c` (`~400` satır C).

---

## Neden ayrı bir loader?

Windows'ta Rust'ın `thread_local! { ... = const { ... } }` değişkenleri
**native TLS** kullanır: derleyici `gs:[0x58]` (modül TLS dizisi) üzerinden
erişir. Tokio'nun runtime `CONTEXT`'i tam olarak böyledir. Normalde bu dizi ve
her thread için blokları **Windows loader** hazırlar; elle map edilen bir modül
kayıtlı olmadığı için bu bloklar yoktur ve tokio "context destroyed" paniği verir.

`TlsAlloc`/`TlsSetValue` ise **başka bir diziye** (`TEB+0x1480`) yazar; bu yüzden
klasik "TlsSetValue ile TLS kur" yaklaşımı Rust/tokio'yu çalıştırmaz.

Loader bunu şöyle çözer:

1. PE'yi tercih edilen base'e map eder, relokasyonları ve import'ları uygular,
   `.pdata` unwind tablosunu `RtlAddFunctionTable` ile kaydeder.
2. PEB modül listesini tarayıp modül TLS dizisinde **boş bir slot** seçer
   (`gs:[0x58]` dizisinde `0` ve kullanılan indeksler dışında).
3. Payload'ın TLS template'ini `HeapAlloc` bloğuna kopyalar ve
   `((PVOID*)__readgsqword(0x58))[slot]`'a yazar.
4. Payload'ın IAT'sinde `CreateThread`'i shim'ler: payload'ın açtığı her thread
   kendi TLS bloğunu alır.
5. Thread çıkışında bloğu bir **FLS callback** ile temizler. (Temizlenmezse
   ntdll bunu modül TLS'i sanıp `RtlFreeHeap` eder ve heap bozulur.)
6. `ExitProcess`/`ExitThread` hook'ları da aynı FLS temizliğini **erkene almadan**
   kurar; böylece payload'ın TLS destructor'ları çalıştıktan sonra blok bırakılır.

Sonuç: tokio çok thread'li runtime, zamanlayıcılar, TCP, `std::thread`,
`thread_local!` — hepsi map edilmiş imajda normal çalışır.

---

## Derleme

```powershell
powershell -ExecutionPolicy Bypass -File rust\tools\winmap\build.ps1
# -> rust\tools\winmap\nyx-winmap.exe
```

MSVC C++ araçları gerekir (Visual Studio Build Tools). `vcvars64.bat` otomatik
bulunur.

---

## Kullanım

### Dosyadan

```bat
nyx-winmap.exe rust\target\release\nyx-agent.exe
```

Payload'ın argv'si `nyx-winmap`'in argv'sinden yeniden yazılır: ilk argüman
payload yolu, kalanlar payload'a geçer.

### Dosyasız (stdin)

Agent imajı **hiç diske yazılmadan** stdin'den okunur:

```bat
set MAP=-
nyx-winmap.exe < rust\target\release\nyx-agent.exe
```

PowerShell (yerleşik `<` yoktur):

```powershell
$env:MAP = "-"
Start-Process -FilePath rust\tools\winmap\nyx-winmap.exe `
  -RedirectStandardInput rust\target\release\nyx-agent.exe -NoNewWindow
```

`Start-Process` ortam değişkenlerini devralır; agent yapılandırması da ortamdan
gelir (`NYX_GATEWAY`, `NYX_ENROLL`, `NYX_SERVER_PUBKEY`, `NYX_FILELESS`, `NYX_ID`).

Tam fileless örnek:

```powershell
$env:NYX_GATEWAY="127.0.0.1:8081"
$env:NYX_ENROLL="<enrollment-token>"
$env:NYX_SERVER_PUBKEY="<64-hex>"
$env:NYX_FILELESS="1"
$env:NYX_ID="lab-1"
$env:MAP="-"
Start-Process -FilePath rust\tools\winmap\nyx-winmap.exe `
  -RedirectStandardInput rust\target\release\nyx-agent.exe -NoNewWindow
```

### Ortam değişkenleri

| Değişken | Anlamı |
|---|---|
| `MAP=<pe>` | Payload yolu (argv yoksa). `MAP=-` = stdin. |
| `TLSIDX=<n>` | Modül TLS slotunu zorla (otomatik seçim sorun çıkarırsa). |
| `WAITMS=<ms>` | Payload thread'i için bekleme süresi (varsayılan 20000). |
| `DIRECT=1` | Entry'yi loader'ın ana thread'inde çalıştır (hata ayıklama). |
| `NOTLS=1` | TLS kurulumunu kapat (yalnız teşhis). |
| `NOCB=1` | Payload TLS callback'lerini çalıştırma (yalnız teşhis). |
| `NOEXITHOOK=1` | `ExitProcess`/`ExitThread` hook'larını kurma (yalnız teşhis). |

---

## Doğrulanan senaryolar (2026-11-26)

| Senaryo | Sonuç |
|---|---|
| `tokiohello` (`#[tokio::main]`) | `TOKIO MAPPED OK`; çok thread'li runtime temiz kapanış |
| Tokio TCP + `sleep` + `spawn` | bağlantı, timer ve görev çalıştı |
| C `__declspec(thread)` (main + worker) | thread başına ayrı değerler doğru |
| `nyx-agent.exe` (stdin, `NYX_FILELESS=1`) | enroll + WS bağlantısı + `echo INMEM-OK` görevi (`exit 0`) |
| Çalışma dizini | boş (key/state yok) |
| Süreç modül listesi | `agent` modülü **yok** (yalnız loader) |

---

## Sınırlar

- Yalnız x64 PE ve EXE entry-point desteklenir; DLL (`DllMain`/export) için
  genişletme gerekir.
- İmaj PEB'e kayıtlı **değildir** (tasarım gereği); modül listelerinde ve
  imza tabanlı kontrollerde görünmez. Bu, "yüklenmiş modül" beklentisi olan
  bazı araçlarla uyumsuzluk yaratabilir.
- TLS slotu olarak süreçteki modül TLS dizisinin boş bir elemanı kullanılır;
  çok sayıda TLS'li DLL yüklenirse `TLSIDX` ile sabitlemek gerekebilir.
- Payload **yeni süreç** değildir: süreç adı `nyx-winmap.exe` olarak kalır,
  aynı süreçte çalışır.
- Loader'ın kendisi bir dosyadır. "Diske hiçbir şey yazmama" hedefi agent
  imajı içindir; loader'ı da sil-pending yöntemiyle başlatıp görünmez yapmak
  mümkündür (sunucu bootstrap'ına eklenmesi planlanıyor).

---

## Sorun giderme

| Belirti | Çözüm |
|---|---|
| `EXCEPTION ... target=...` ve yığın | `TLSIDX=2,3,4...` deneyin; `NOTLS=1` ile karşılaştırın. |
| Payload penceresi hemen kapanıyor | `WAITMS=60000`; konsol çıktısını dosyaya alın. |
| `usage: loader3 ...` | Payload'a argv geçtiğinde fileless agent argv'yi yok sayar; `NYX_FILELESS=1` ve env değişkenlerini kontrol edin. |
| Agent enroll olmuyor | `NYX_SERVER_PUBKEY` sunucunun açılışta bastığı `noise public key` ile aynı mı? |
| Heap corruption (0xC0000374) | Eski loader kullanılıyor olabilir; FLS temizliği bu sürümde. |

---

## Sonraki adım

Sunucunun Windows bootstrap'ı şu an *staged* (TEMP + self-delete). `nyx-winmap`
yolu doğrulandı; sıradaki iş bunu `/stage` üzerinden otomatikleştirmek:
loader'ı delete-pending başlatmak ve agent imajını stdin'den beslemek.