#!/usr/bin/env python3
"""
Redis Security Scanner
=======================
Tool screening untuk mengaudit konfigurasi keamanan Redis (single instance)
terhadap checklist hardening standar (network, auth, TLS, dangerous commands,
memory/persistence, dsb).

Cara pakai:
    python3 redis_security_scan.py --host 127.0.0.1 --port 6379 --password xxx
    python3 redis_security_scan.py --host 127.0.0.1 --password xxx --output json > report.json
    python3 redis_security_scan.py --host 127.0.0.1 --password xxx --output html > report.html

Catatan:
- Tool ini HANYA melakukan operasi read-only (CONFIG GET, ACL LIST, COMMAND INFO,
  INFO, PING). Tidak pernah menjalankan FLUSHALL/FLUSHDB/perintah destruktif apapun.
- Sebagian item (permission file RDB/AOF, user OS non-root, versi CVE terbaru)
  tidak bisa dicek lewat protokol Redis dan ditandai sebagai MANUAL.
"""

import argparse
import json
import socket
import sys
from datetime import datetime, timezone

try:
    import redis
except ImportError:
    print("Package 'redis' belum terinstall. Jalankan: pip install redis --break-system-packages")
    sys.exit(1)


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------

STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_WARN = "WARN"
STATUS_INFO = "INFO"
STATUS_MANUAL = "MANUAL"
STATUS_ERROR = "ERROR"

DANGEROUS_COMMANDS = [
    "FLUSHALL", "FLUSHDB", "CONFIG", "SHUTDOWN", "DEBUG",
    "KEYS", "EVAL", "EVALSHA", "SCRIPT", "SLAVEOF", "REPLICAOF",
    "MODULE", "SAVE", "BGSAVE", "BGREWRITEAOF", "MONITOR",
]


class Result:
    def __init__(self, check_id, category, title, status, detail, recommendation=""):
        self.check_id = check_id
        self.category = category
        self.title = title
        self.status = status
        self.detail = detail
        self.recommendation = recommendation

    def to_dict(self):
        return {
            "id": self.check_id,
            "category": self.category,
            "title": self.title,
            "status": self.status,
            "detail": self.detail,
            "recommendation": self.recommendation,
        }


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

class RedisSecurityScanner:
    def __init__(self, host, port, password=None, username=None, use_tls=False,
                 socket_timeout=5, skip_live_auth_test=False):
        self.host = host
        self.port = port
        self.password = password
        self.username = username
        self.use_tls = use_tls
        self.socket_timeout = socket_timeout
        self.skip_live_auth_test = skip_live_auth_test
        self.results = []
        self.client = None
        self._config_cache = {}

    # -- connection -----------------------------------------------------

    def connect(self):
        kwargs = dict(
            host=self.host,
            port=self.port,
            socket_timeout=self.socket_timeout,
            socket_connect_timeout=self.socket_timeout,
            decode_responses=True,
        )
        if self.password:
            kwargs["password"] = self.password
        if self.username:
            kwargs["username"] = self.username
        if self.use_tls:
            kwargs["ssl"] = True
            kwargs["ssl_cert_reqs"] = None
        self.client = redis.Redis(**kwargs)
        self.client.ping()

    def add(self, check_id, category, title, status, detail, recommendation=""):
        self.results.append(Result(check_id, category, title, status, detail, recommendation))

    def safe_config_get(self, key):
        if key in self._config_cache:
            return self._config_cache[key]
        try:
            val = self.client.config_get(key)
            self._config_cache[key] = val
            return val
        except redis.exceptions.ResponseError as e:
            self._config_cache[key] = None
            return None

    # -- individual checks ------------------------------------------------

    def check_bind(self):
        cfg = self.safe_config_get("bind")
        val = (cfg or {}).get("bind", "")
        if cfg is None:
            self.add("NET-01", "Network & Akses", "Bind interface", STATUS_MANUAL,
                      "CONFIG GET 'bind' tidak diizinkan/tidak diketahui (mungkin CONFIG di-disable).",
                      "Cek manual isi redis.conf: pastikan 'bind' tidak 0.0.0.0.")
            return
        if not val:
            self.add("NET-01", "Network & Akses", "Bind interface", STATUS_WARN,
                      "Direktif 'bind' kosong/tidak diset eksplisit.",
                      "Set 'bind' ke IP privat/loopback spesifik, jangan biarkan default semua interface.")
        elif "0.0.0.0" in val or val.strip() == "*":
            self.add("NET-01", "Network & Akses", "Bind interface", STATUS_FAIL,
                      f"Redis bind ke semua interface: '{val}'.",
                      "Set 'bind 127.0.0.1 <ip-privat-anda>' agar tidak listen di semua interface.")
        else:
            self.add("NET-01", "Network & Akses", "Bind interface", STATUS_PASS,
                      f"Bind sudah dibatasi: '{val}'.")

    def check_protected_mode(self):
        cfg = self.safe_config_get("protected-mode")
        val = (cfg or {}).get("protected-mode", "")
        if val.lower() == "yes":
            self.add("NET-02", "Network & Akses", "Protected mode", STATUS_PASS,
                      "protected-mode aktif (yes).")
        elif val.lower() == "no":
            self.add("NET-02", "Network & Akses", "Protected mode", STATUS_FAIL,
                      "protected-mode dinonaktifkan (no).",
                      "Set 'protected-mode yes' di redis.conf.")
        else:
            self.add("NET-02", "Network & Akses", "Protected mode", STATUS_MANUAL,
                      "Tidak bisa membaca status protected-mode.",
                      "Cek manual di redis.conf.")

    def check_port_and_unauth_access(self):
        # Live test: coba koneksi TANPA kredensial ke host:port yang sama
        if self.skip_live_auth_test:
            self.add("AUTH-00", "Autentikasi & Otorisasi", "Live test akses tanpa auth", STATUS_INFO,
                      "Dilewati (--skip-live-auth-test).")
            return
        try:
            test_kwargs = dict(
                host=self.host, port=self.port,
                socket_timeout=3, socket_connect_timeout=3,
                decode_responses=True,
            )
            if self.use_tls:
                test_kwargs["ssl"] = True
                test_kwargs["ssl_cert_reqs"] = None
            anon_client = redis.Redis(**test_kwargs)
            anon_client.ping()
            # Kalau sampai sini tanpa exception -> auth TIDAK diwajibkan
            self.add("AUTH-00", "Autentikasi & Otorisasi", "Live test akses tanpa auth", STATUS_FAIL,
                      "Berhasil PING ke Redis TANPA username/password sama sekali!",
                      "Segera set 'requirepass' kuat atau ACL, ini adalah temuan kritis.")
        except redis.exceptions.AuthenticationError:
            self.add("AUTH-00", "Autentikasi & Otorisasi", "Live test akses tanpa auth", STATUS_PASS,
                      "Koneksi tanpa kredensial ditolak (AuthenticationError) — auth wajib diterapkan.")
        except redis.exceptions.ResponseError as e:
            self.add("AUTH-00", "Autentikasi & Otorisasi", "Live test akses tanpa auth", STATUS_PASS,
                      f"Koneksi tanpa kredensial ditolak: {e}")
        except (socket.timeout, redis.exceptions.ConnectionError) as e:
            self.add("AUTH-00", "Autentikasi & Otorisasi", "Live test akses tanpa auth", STATUS_INFO,
                      f"Tidak bisa menguji (kemungkinan diblokir firewall/network, ini bagus): {e}")

    def check_requirepass(self):
        cfg = self.safe_config_get("requirepass")
        if cfg is None:
            self.add("AUTH-01", "Autentikasi & Otorisasi", "requirepass", STATUS_MANUAL,
                      "Tidak bisa membaca CONFIG requirepass (mungkin CONFIG dibatasi ACL — ini justru bagus).",
                      "Pastikan requirepass/ACL password sudah diset kuat.")
            return
        val = (cfg or {}).get("requirepass", "")
        if val:
            self.add("AUTH-01", "Autentikasi & Otorisasi", "requirepass", STATUS_PASS,
                      "requirepass sudah diset (nilai tidak ditampilkan demi keamanan).")
        else:
            self.add("AUTH-01", "Autentikasi & Otorisasi", "requirepass", STATUS_WARN,
                      "requirepass kosong. Jika Anda sudah pakai ACL penuh (Redis 6+), ini bisa OK.",
                      "Pastikan minimal ACL user 'default' tidak nopass, atau requirepass diset.")

    def check_acl(self):
        try:
            acl_list = self.client.acl_list()
        except (redis.exceptions.ResponseError, redis.exceptions.ConnectionError) as e:
            self.add("AUTH-02", "Autentikasi & Otorisasi", "ACL users", STATUS_MANUAL,
                      f"Tidak bisa menjalankan ACL LIST: {e}", "Cek manual dengan 'redis-cli ACL LIST'.")
            return

        self.add("AUTH-02", "Autentikasi & Otorisasi", "ACL users terdaftar", STATUS_INFO,
                  f"{len(acl_list)} user ACL ditemukan.")

        default_line = next((l for l in acl_list if l.startswith("user default")), None)
        if default_line:
            if "nopass" in default_line and "off" not in default_line:
                self.add("AUTH-03", "Autentikasi & Otorisasi", "User default ACL", STATUS_FAIL,
                          "User 'default' aktif dengan nopass (tanpa password).",
                          "Set password untuk user default, atau nonaktifkan ('user default off') jika pakai user khusus per-app.")
            elif " on " in f" {default_line} " and "nopass" not in default_line:
                self.add("AUTH-03", "Autentikasi & Otorisasi", "User default ACL", STATUS_WARN,
                          "User 'default' masih aktif (on) dengan password. Pertimbangkan user terpisah per aplikasi.",
                          "Buat ACL user khusus per aplikasi dengan permission minimal; nonaktifkan default jika sudah tidak dipakai.")
            elif " off" in default_line:
                self.add("AUTH-03", "Autentikasi & Otorisasi", "User default ACL", STATUS_PASS,
                          "User 'default' sudah dinonaktifkan.")
        if len(acl_list) <= 1:
            self.add("AUTH-04", "Autentikasi & Otorisasi", "Segregasi user per aplikasi", STATUS_WARN,
                      "Hanya ada user 'default', belum ada ACL user khusus per aplikasi.",
                      "Buat ACL user per aplikasi dengan 'ACL SETUSER <nama> on >pass ~prefix:* +@read' dsb.")
        else:
            self.add("AUTH-04", "Autentikasi & Otorisasi", "Segregasi user per aplikasi", STATUS_PASS,
                      "Ditemukan lebih dari satu ACL user (indikasi segregasi akses).")

    def check_dangerous_commands(self):
        findings = []
        for cmd in DANGEROUS_COMMANDS:
            try:
                info = self.client.execute_command("COMMAND", "INFO", cmd)
                if isinstance(info, dict):
                    # redis-py >= 4 parses COMMAND INFO into {cmd_name: {...} or None}
                    exists = any(v is not None for v in info.values())
                elif isinstance(info, (list, tuple)):
                    exists = bool(info) and info[0] is not None
                else:
                    exists = info is not None
            except redis.exceptions.ResponseError:
                exists = None  # tidak diketahui (mis. COMMAND sendiri dibatasi via ACL)
            except TypeError:
                # redis-py gagal parse response nil -> command tidak dikenal
                # (kemungkinan besar sudah di-rename-command ke "" / dihapus)
                exists = False
            if exists is True:
                findings.append(cmd)
        if findings:
            self.add("CMD-01", "Hardening Konfigurasi", "Dangerous commands availability", STATUS_WARN,
                      f"Command berikut masih tersedia dengan nama aslinya: {', '.join(findings)}.",
                      "Rename atau disable via 'rename-command' di redis.conf, atau batasi lewat ACL "
                      "(-@dangerous) untuk user non-admin.")
        else:
            self.add("CMD-01", "Hardening Konfigurasi", "Dangerous commands availability", STATUS_PASS,
                      "Semua command berisiko tinggi yang dicek sudah di-rename/disable/tidak terlihat.")

    def check_tls(self):
        cfg = self.safe_config_get("tls-port")
        val = (cfg or {}).get("tls-port", "0")
        if self.use_tls:
            self.add("TLS-01", "Enkripsi", "TLS in-transit", STATUS_PASS,
                      "Koneksi scanner ini sendiri menggunakan TLS.")
        elif val and val != "0":
            self.add("TLS-01", "Enkripsi", "TLS in-transit", STATUS_INFO,
                      f"tls-port dikonfigurasi ({val}) tapi scan ini connect tanpa TLS ke port biasa.",
                      "Pastikan port non-TLS (plain) ditutup/tidak dipakai aplikasi produksi.")
        else:
            self.add("TLS-01", "Enkripsi", "TLS in-transit", STATUS_WARN,
                      "Tidak terdeteksi konfigurasi TLS (tls-port tidak diset).",
                      "Aktifkan TLS (Redis 6+) untuk enkripsi data in-transit, terutama jika traffic melewati jaringan yang tidak sepenuhnya trusted.")

    def check_maxmemory(self):
        cfg = self.safe_config_get("maxmemory")
        val = (cfg or {}).get("maxmemory", "0")
        policy_cfg = self.safe_config_get("maxmemory-policy")
        policy = (policy_cfg or {}).get("maxmemory-policy", "noeviction")

        if val == "0":
            self.add("MEM-01", "Hardening Konfigurasi", "maxmemory", STATUS_WARN,
                      "maxmemory tidak dibatasi (0 = unlimited). Berisiko OOM / resource exhaustion.",
                      "Set maxmemory sesuai kapasitas server, misal 70-80% dari RAM yang dialokasikan.")
        else:
            self.add("MEM-01", "Hardening Konfigurasi", "maxmemory", STATUS_PASS,
                      f"maxmemory diset: {val} bytes.")

        self.add("MEM-02", "Hardening Konfigurasi", "maxmemory-policy", STATUS_INFO,
                  f"Policy saat ini: {policy}.",
                  "Pilih policy sesuai use-case (mis. allkeys-lru untuk cache murni).")

    def check_maxclients(self):
        cfg = self.safe_config_get("maxclients")
        val = (cfg or {}).get("maxclients", "")
        if val:
            self.add("NET-03", "Hardening Konfigurasi", "maxclients", STATUS_PASS,
                      f"maxclients diset: {val}.")
        else:
            self.add("NET-03", "Hardening Konfigurasi", "maxclients", STATUS_MANUAL,
                      "Tidak bisa membaca maxclients.", "Cek manual, pastikan tidak dibiarkan default terlalu besar.")

    def check_persistence(self):
        cfg = self.safe_config_get("appendonly")
        aof = (cfg or {}).get("appendonly", "no")
        save_cfg = self.safe_config_get("save")
        save_val = (save_cfg or {}).get("save", "")
        self.add("PERS-01", "Persistence & Backup", "Konfigurasi persistence", STATUS_INFO,
                  f"appendonly={aof}, save='{save_val or '(kosong/disabled)'}'.",
                  "Pastikan strategi persistence sesuai kebutuhan RPO, dan file RDB/AOF punya permission 600, backup terenkripsi.")
        self.add("PERS-02", "Persistence & Backup", "Permission file RDB/AOF di disk", STATUS_MANUAL,
                  "Tidak bisa dicek lewat koneksi Redis.",
                  "Cek manual di server: 'ls -la <dir>/*.rdb *.aof' pastikan chmod 600, owner user redis.")

    def check_version_and_logging(self):
        try:
            info = self.client.info("server")
            version = info.get("redis_version", "unknown")
            self.add("VER-01", "Hardening Konfigurasi", "Versi Redis", STATUS_INFO,
                      f"Redis version: {version}.",
                      "Bandingkan dengan versi stable terbaru di redis.io/download dan cek CVE yang relevan.")
        except Exception as e:
            self.add("VER-01", "Hardening Konfigurasi", "Versi Redis", STATUS_ERROR, str(e))

        cfg = self.safe_config_get("logfile")
        logfile = (cfg or {}).get("logfile", "")
        self.add("LOG-01", "Monitoring & Audit", "Logging", STATUS_INFO,
                  f"logfile='{logfile or '(stdout/empty)'}'.",
                  "Pastikan log dikirim ke lokasi persisten dan dimonitor (SIEM/log aggregator).")

    def check_root_process(self):
        self.add("OS-01", "Hardening Konfigurasi", "Proses berjalan sebagai non-root", STATUS_MANUAL,
                  "Tidak bisa dicek lewat protokol Redis.",
                  "Cek manual di server: 'ps aux | grep redis-server' pastikan bukan user root.")

    # -- runner -----------------------------------------------------------

    def run_all(self):
        checks = [
            self.check_bind,
            self.check_protected_mode,
            self.check_port_and_unauth_access,
            self.check_requirepass,
            self.check_acl,
            self.check_dangerous_commands,
            self.check_tls,
            self.check_maxmemory,
            self.check_maxclients,
            self.check_persistence,
            self.check_version_and_logging,
            self.check_root_process,
        ]
        for c in checks:
            try:
                c()
            except Exception as e:
                self.add(c.__name__.upper(), "Error", c.__name__, STATUS_ERROR, f"Exception saat menjalankan check: {e}")
        return self.results


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

STATUS_COLOR = {
    STATUS_PASS: "\033[92m",
    STATUS_FAIL: "\033[91m",
    STATUS_WARN: "\033[93m",
    STATUS_INFO: "\033[94m",
    STATUS_MANUAL: "\033[96m",
    STATUS_ERROR: "\033[91m",
}
RESET = "\033[0m"


def print_text_report(results, host, port, no_color=False):
    print(f"\n=== Redis Security Scan Report ===")
    print(f"Target : {host}:{port}")
    print(f"Waktu  : {datetime.now(timezone.utc).isoformat()}Z\n")

    by_cat = {}
    for r in results:
        by_cat.setdefault(r.category, []).append(r)

    for cat, items in by_cat.items():
        print(f"--- {cat} ---")
        for r in items:
            color = "" if no_color else STATUS_COLOR.get(r.status, "")
            reset = "" if no_color else RESET
            print(f"[{color}{r.status:6}{reset}] {r.check_id:8} {r.title}")
            print(f"          {r.detail}")
            if r.recommendation:
                print(f"          -> Rekomendasi: {r.recommendation}")
        print()

    counts = {}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    print("=== Ringkasan ===")
    for status in [STATUS_FAIL, STATUS_WARN, STATUS_PASS, STATUS_INFO, STATUS_MANUAL, STATUS_ERROR]:
        if status in counts:
            print(f"  {status:6}: {counts[status]}")
    if counts.get(STATUS_FAIL):
        print(f"\n⚠️  Ditemukan {counts[STATUS_FAIL]} temuan KRITIS (FAIL). Segera tindak lanjuti.")
    print()


def print_json_report(results, host, port):
    output = {
        "target": f"{host}:{port}",
        "scanned_at": datetime.now(timezone.utc).isoformat() + "Z",
        "results": [r.to_dict() for r in results],
        "summary": {},
    }
    for r in results:
        output["summary"][r.status] = output["summary"].get(r.status, 0) + 1
    print(json.dumps(output, indent=2, ensure_ascii=False))


def print_html_report(results, host, port):
    counts = {}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1

    badge_color = {
        STATUS_PASS: "#16a34a", STATUS_FAIL: "#dc2626", STATUS_WARN: "#d97706",
        STATUS_INFO: "#2563eb", STATUS_MANUAL: "#0891b2", STATUS_ERROR: "#dc2626",
    }

    rows = ""
    by_cat = {}
    for r in results:
        by_cat.setdefault(r.category, []).append(r)

    for cat, items in by_cat.items():
        rows += f'<tr><td colspan="4" style="background:#f3f4f6;font-weight:600;padding:8px 12px;">{cat}</td></tr>\n'
        for r in items:
            color = badge_color.get(r.status, "#6b7280")
            rows += f"""<tr>
  <td style="padding:8px 12px;"><span style="background:{color};color:white;padding:2px 8px;border-radius:4px;font-size:12px;font-weight:600;">{r.status}</span></td>
  <td style="padding:8px 12px;font-family:monospace;font-size:12px;color:#6b7280;">{r.check_id}</td>
  <td style="padding:8px 12px;"><strong>{r.title}</strong><br><span style="color:#374151;font-size:14px;">{r.detail}</span>
  {f'<br><span style="color:#0891b2;font-size:13px;">→ {r.recommendation}</span>' if r.recommendation else ''}</td>
</tr>\n"""

    summary_html = "".join(
        f'<span style="background:{badge_color.get(s,"#6b7280")};color:white;padding:4px 10px;border-radius:4px;margin-right:6px;font-size:13px;">{s}: {c}</span>'
        for s, c in counts.items()
    )

    html = f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="UTF-8">
<title>Redis Security Scan Report</title>
</head>
<body style="font-family:system-ui,-apple-system,sans-serif;max-width:900px;margin:40px auto;padding:0 20px;color:#111827;">
  <h1 style="margin-bottom:4px;">Redis Security Scan Report</h1>
  <p style="color:#6b7280;">Target: <strong>{host}:{port}</strong> &middot; Waktu: {datetime.now(timezone.utc).isoformat()}Z</p>
  <div style="margin:16px 0 24px;">{summary_html}</div>
  <table style="width:100%;border-collapse:collapse;border:1px solid #e5e7eb;">
    {rows}
  </table>
  <p style="color:#9ca3af;font-size:12px;margin-top:24px;">
    Item berstatus MANUAL tidak bisa diverifikasi lewat protokol Redis dan perlu dicek langsung di server.
  </p>
</body>
</html>"""
    print(html)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Redis Security Screening Tool")
    parser.add_argument("--host", required=True, help="Host/IP Redis")
    parser.add_argument("--port", type=int, default=6379, help="Port Redis (default 6379)")
    parser.add_argument("--username", default=None, help="Username ACL (Redis 6+), opsional")
    parser.add_argument("--password", default=None, help="Password (kosongkan jika tidak ada, TIDAK direkomendasikan)")
    parser.add_argument("--tls", action="store_true", help="Gunakan koneksi TLS")
    parser.add_argument("--output", choices=["text", "json", "html"], default="text", help="Format output")
    parser.add_argument("--no-color", action="store_true", help="Matikan warna di output text")
    parser.add_argument("--skip-live-auth-test", action="store_true",
                         help="Lewati test koneksi tanpa kredensial (mis. karena firewall ketat/khawatir noise)")
    args = parser.parse_args()

    scanner = RedisSecurityScanner(
        host=args.host, port=args.port, password=args.password, username=args.username,
        use_tls=args.tls, skip_live_auth_test=args.skip_live_auth_test,
    )

    try:
        scanner.connect()
    except redis.exceptions.AuthenticationError:
        print("ERROR: Autentikasi gagal. Cek --username/--password.", file=sys.stderr)
        sys.exit(2)
    except (redis.exceptions.ConnectionError, socket.timeout, socket.gaierror) as e:
        print(f"ERROR: Tidak bisa konek ke {args.host}:{args.port} -> {e}", file=sys.stderr)
        sys.exit(2)

    results = scanner.run_all()

    if args.output == "json":
        print_json_report(results, args.host, args.port)
    elif args.output == "html":
        print_html_report(results, args.host, args.port)
    else:
        print_text_report(results, args.host, args.port, no_color=args.no_color)

    # Exit code non-zero kalau ada FAIL, berguna untuk CI/CD pipeline
    if any(r.status == STATUS_FAIL for r in results):
        sys.exit(1)


if __name__ == "__main__":
    main()
