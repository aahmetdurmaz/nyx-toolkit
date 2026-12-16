# Agent dağıtımı (Windows, Rust)

1. Agent'ı derle:

   ```bash
   cargo build --release --manifest-path rust/Cargo.toml
   ```

   Çıktı: `rust/target/release/nyx-agent.exe` (tek dosya, bağımlılık yok).

2. `.exe`'yi hedefe kopyala (pscp örneği):

   ```bash
   pscp -pw <sifre> rust/target/release/nyx-agent.exe kullanici@hedef:C:/Users/kullanici/nyx-agent.exe
   ```

3. Hedefte görünmez başlat:

   ```powershell
   Start-Process -FilePath "C:\Users\kullanici\nyx-agent.exe" `
     -ArgumentList '--server','ws://<server-ip>:8080','--token','<token>','--id','vm1' `
     -WindowStyle Hidden
   ```

4. Durdurma: Task Manager'dan `nyx-agent.exe`, veya
   `Stop-Process -Name nyx-agent`.

Not: agent yalnızca dışarı bağlanır; hedefte gelen port/firewall kuralı
gerekmez. Server tarafında 8080 numaralı portun LAN'a açık olması gerekir.
