# Redis Security Scanner

Tool CLI Python untuk melakukan **screening otomatis** konfigurasi keamanan Redis
(single instance) terhadap checklist hardening standar.

## Instalasi

```bash
pip install redis --break-system-packages   # atau: pip install redis (di venv)

python3 -m venv myenv
source myenv/bin/activate
pip install redis
```

## Cara Pakai

```bash
python3 redis_security_scan.py --host 127.0.0.1 --port 6379 --password "PASSWORD_ANDA"
```

### Opsi lain

```bash
# Output JSON (untuk integrasi CI/CD, disimpan sbg artefak, dsb)
python3 redis_security_scan.py --host 10.0.0.5 --password xxx --output json > report.json

# Output HTML (untuk dilihat di browser / dilampirkan ke laporan audit)
python3 redis_security_scan.py --host 10.0.0.5 --password xxx --output html > report.html

# Dengan TLS
python3 redis_security_scan.py --host redis.example.com --port 6380 --password xxx --tls

# Dengan ACL username (Redis 6+)
python3 redis_security_scan.py --host 10.0.0.5 --username app_user --password xxx

# Skip live test koneksi tanpa auth (mis. supaya tidak menimbulkan noise di firewall/IDS)
python3 redis_security_scan.py --host 10.0.0.5 --password xxx --skip-live-auth-test
```

Exit code akan **1** jika ada temuan berstatus `FAIL`, supaya bisa dipakai di pipeline
CI/CD sebagai gerbang (`gate`) sebelum deploy.

## Apa saja yang dicek

| Kategori | Item |
|---|---|
| Network & Akses | `bind`, `protected-mode`, live test koneksi tanpa kredensial |
| Autentikasi & Otorisasi | `requirepass`, ACL users, status user `default`, segregasi user per aplikasi |
| Enkripsi | TLS in-transit |
| Hardening Konfigurasi | Command berbahaya (FLUSHALL/CONFIG/DEBUG/dll), `maxmemory`, `maxmemory-policy`, `maxclients`, versi Redis |
| Persistence & Backup | Konfigurasi `appendonly`/`save` (permission file ditandai MANUAL) |
| Monitoring & Audit | Konfigurasi logging |

Item bertanda **MANUAL** (permission file RDB/AOF, user OS non-root) tidak bisa
diverifikasi lewat protokol Redis — perlu dicek langsung di server (via SSH).

## Status

- `PASS` — sudah sesuai best practice
- `FAIL` — temuan kritis, segera tindak lanjuti
- `WARN` — perlu perhatian, tidak selalu kritis tergantung konteks
- `INFO` — informasi tambahan (bukan pass/fail)
- `MANUAL` — perlu verifikasi manual di server
- `ERROR` — check gagal dijalankan (mis. koneksi terputus di tengah)

## Keamanan Tool Ini

- Tool ini **hanya melakukan operasi read-only**: `CONFIG GET`, `ACL LIST`,
  `COMMAND INFO`, `INFO`, `PING`. Tidak pernah menjalankan perintah destruktif
  seperti `FLUSHALL`/`FLUSHDB`.
- Nilai `requirepass` tidak pernah ditampilkan di laporan (hanya status
  set/tidak-set), untuk menghindari kebocoran credential lewat file laporan.
- Simpan file laporan (terutama JSON/HTML) di tempat yang aman karena
  mengandung informasi topologi & konfigurasi keamanan sistem Anda.

## Menjalankan sebagai bagian dari audit rutin

Contoh cron job mingguan yang mengirim laporan JSON ke direktori arsip:

```bash
0 3 * * 1 /usr/bin/python3 /opt/tools/redis_security_scan.py \
  --host 10.0.0.5 --password "$(cat /etc/secrets/redis_pass)" \
  --output json > /var/log/redis-audit/$(date +\%F).json
```
