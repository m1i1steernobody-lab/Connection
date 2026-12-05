#!/usr/bin/env bash
# ============================================================================
#  proxy_full_setup.sh  v2.1
#  HTTP(S) + SOCKS5 proxy stack — dependency-proof, verified from outside
#
#  install   : تثبيت كامل (Squid + SOCKS5 + جدار ناري + إشراف تلقائي)
#  info      : طباعة بيانات الاتصال
#  test      : إعادة كل الاختبارات
#  diag      : تشخيص "ليه مش بيتصل من برّه"
#  rotate    : توليد باسورد جديد
#  uninstall : إزالة كل حاجة
#
#  تغيير البورتات:  HTTP_PORT=8443 SOCKS_PORT=1081 bash proxy_full_setup.sh
# ============================================================================
set -uo pipefail
export DEBIAN_FRONTEND=noninteractive

VERSION="2.1"
ACTION="${1:-install}"
HTTP_PORT="${HTTP_PORT:-3128}"
SOCKS_PORT="${SOCKS_PORT:-1080}"
STATE_DIR="/etc/proxy-stack"
CREDS_FILE="$STATE_DIR/creds"
INFO_FILE="/root/proxy-info.txt"
SOCKS_ENGINE=""   # gost | python
PUBLIC_IP=""
EXT_IFACE=""

C_R='\033[1;31m'; C_G='\033[1;32m'; C_Y='\033[1;33m'; C_B='\033[1;36m'; C_N='\033[0m'
log()  { printf "${C_B}[*]${C_N} %s\n" "$*"; }
ok()   { printf "${C_G}[+]${C_N} %s\n" "$*"; }
warn() { printf "${C_Y}[!]${C_N} %s\n" "$*"; }
bad()  { printf "${C_R}[x]${C_N} %s\n" "$*"; }

need_root() {
  if [ "$(id -u)" != "0" ]; then
    bad "لازم تشغّله بـ root:  sudo bash $0 $ACTION"
    exit 1
  fi
}

have() { command -v "$1" >/dev/null 2>&1; }

# ------------------------------------------------------------------ utilities
get_public_ip() {
  local url out
  for url in "https://api.ipify.org" "https://ifconfig.me/ip" "https://icanhazip.com" "https://4.ident.me"; do
    out=$(curl -4fsS --max-time 12 "$url" 2>/dev/null | tr -d '[:space:]')
    case "$out" in
      ''|*[!0-9.]*) : ;;
      *) printf '%s' "$out"; return 0 ;;
    esac
  done
  return 1
}

get_iface() {
  ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'
}

load_or_create_creds() {
  mkdir -p "$STATE_DIR"; chmod 700 "$STATE_DIR"
  if [ -f "$CREDS_FILE" ]; then
    # shellcheck disable=SC1090
    . "$CREDS_FILE"
  fi
  PROXY_USER="${PROXY_USER:-proxyuser}"
  if [ -z "${PROXY_PASS:-}" ]; then
    PROXY_PASS=$(openssl rand -hex 16 2>/dev/null)
    [ -z "$PROXY_PASS" ] && PROXY_PASS=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
  fi
  printf 'PROXY_USER=%s\nPROXY_PASS=%s\n' "$PROXY_USER" "$PROXY_PASS" > "$CREDS_FILE"
  chmod 600 "$CREDS_FILE"
}

pkg_install() {
  if have apt-get; then
    apt-get update -qq >/dev/null 2>&1
    apt-get install -y -qq "$@" >/dev/null 2>&1
  elif have dnf; then
    dnf install -y -q "$@" >/dev/null 2>&1
  elif have yum; then
    yum install -y -q "$@" >/dev/null 2>&1
  else
    return 1
  fi
}

have_systemd() { [ -d /run/systemd/system ] && have systemctl; }

# ------------------------------------------------------------------ squid
find_ncsa_auth() {
  local p
  for p in /usr/lib/squid/basic_ncsa_auth /usr/lib64/squid/basic_ncsa_auth \
           /usr/local/libexec/squid/basic_ncsa_auth /usr/libexec/squid/basic_ncsa_auth; do
    [ -x "$p" ] && { printf '%s' "$p"; return 0; }
  done
  find /usr -maxdepth 4 -name basic_ncsa_auth -type f 2>/dev/null | head -n1
}

squid_service_name() {
  local s
  for s in squid squid3; do
    if have systemctl && systemctl list-unit-files 2>/dev/null | grep -q "^${s}\.service"; then
      printf '%s' "$s"; return 0
    fi
  done
  printf 'squid'
}

write_squid_conf() {
  local mode="$1" out="$2" ncsa
  ncsa=$(find_ncsa_auth)
  [ -z "$ncsa" ] && ncsa=/usr/lib/squid/basic_ncsa_auth
  if [ "$mode" = "full" ]; then
    cat > "$out" <<EOF
# proxy-stack v${VERSION} — HTTP(S) proxy with full TCP CONNECT
http_port 0.0.0.0:${HTTP_PORT}
visible_hostname private-proxy
httpd_suppress_version_string on

auth_param basic program ${ncsa} /etc/squid/passwd
auth_param basic children 30
auth_param basic realm PrivateProxy
auth_param basic credentialsttl 24 hours
auth_param basic casesensitive on

acl authenticated proxy_auth REQUIRED
acl CONNECT method CONNECT
acl allports port 1-65535

http_access allow authenticated allports
http_access allow authenticated CONNECT
http_access deny all

via off
forwarded_for delete

# keep long-lived tunnels alive (SSH / SFTP / rsync / RDP)
client_idle_pconn_timeout 120 minutes
server_idle_pconn_timeout 120 minutes
read_timeout 120 minutes
request_timeout 120 minutes
pconn_timeout 120 minutes
shutdown_lifetime 1 seconds
EOF
  else
    cat > "$out" <<EOF
http_port 0.0.0.0:${HTTP_PORT}
auth_param basic program ${ncsa} /etc/squid/passwd
auth_param basic realm PrivateProxy
acl authenticated proxy_auth REQUIRED
acl CONNECT method CONNECT
http_access allow authenticated
http_access deny all
via off
forwarded_for delete
EOF
  fi
}

setup_squid() {
  log "تثبيت Squid..."
  if ! have squid; then
    pkg_install squid || { bad "تثبيت Squid فشل — تأكد إن الريبو شغال (apt update)"; return 1; }
  fi
  have apache2-utils || have htpasswd || pkg_install apache2-utils httpd-tools || true

  log "توليد مستخدم/باسورد للبروكسي..."
  local htpasswd_bin="/etc/squid/passwd"
  mkdir -p /etc/squid
  if have htpasswd; then
    htpasswd -bc "$htpasswd_bin" "$PROXY_USER" "$PROXY_PASS" >/dev/null 2>&1
  else
    printf '%s:%s\n' "$PROXY_USER" "$(openssl passwd -apr1 "$PROXY_PASS")" > "$htpasswd_bin"
  fi
  # perms: squid runs as 'proxy' (debian) or 'squid' (rhel)
  local owner=proxy
  id squid >/dev/null 2>&1 && owner=squid
  if id "$owner" >/dev/null 2>&1; then
    chown "$owner":"$owner" "$htpasswd_bin" 2>/dev/null || true
  fi
  chmod 640 "$htpasswd_bin"

  local tmpconf="/tmp/squid-new-$$.conf"
  write_squid_conf full "$tmpconf"
  if ! squid -k parse -f "$tmpconf" >/tmp/squid-parse.log 2>&1; then
    warn "الإعداد الكامل مش مقبول على نسخة Squid دي — هجرب النسخة المبسطة."
    write_squid_conf mini "$tmpconf"
    if ! squid -k parse -f "$tmpconf" >/tmp/squid-parse.log 2>&1; then
      bad "Squid مش قادر يقبل الإعداد. آخر خطأ:"
      tail -n 5 /tmp/squid-parse.log
      return 1
    fi
  fi
  ok "إعدادات Squid سليمة."

  [ -f /etc/squid/squid.conf ] && cp -f /etc/squid/squid.conf "/etc/squid/squid.conf.bak.$(date +%s)"
  cp -f "$tmpconf" /etc/squid/squid.conf

  local svc; svc=$(squid_service_name)
  if have_systemd; then
    mkdir -p "/etc/systemd/system/${svc}.service.d"
    cat > "/etc/systemd/system/${svc}.service.d/proxy-stack.conf" <<EOF
[Service]
Restart=always
RestartSec=2
LimitNOFILE=65535
EOF
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable "$svc" >/dev/null 2>&1 || true
    systemctl restart "$svc" >/dev/null 2>&1 || true
    sleep 2
    if systemctl is-active --quiet "$svc"; then
      ok "Squid شغّال على ${HTTP_PORT}"
      return 0
    fi
    bad "Squid مشتغلش. آخر 5 أسطر من اللوج:"
    tail -n 5 /var/log/squid/cache.log 2>/dev/null || journalctl -u "$svc" -n 5 --no-pager 2>/dev/null
    return 1
  fi
  # no systemd
  squid -k shutdown >/dev/null 2>&1 || true
  sleep 1
  squid -sYC >/dev/null 2>&1 || true
  squid >/dev/null 2>&1 || true
  sleep 2
  if ss -lnt 2>/dev/null | grep -q ":${HTTP_PORT}\b"; then
    ok "Squid شغّال على ${HTTP_PORT} (بدون systemd)"
    return 0
  fi
  bad "Squid مشتغلش."
  return 1
}

# ------------------------------------------------------------------ socks5
install_gost() {
  local arch base tmp url
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    armv7l|armv6l) arch=armv7 ;;
    i386|i686) arch=386 ;;
    *) return 1 ;;
  esac
  if [ -x /usr/local/bin/gost ] && /usr/local/bin/gost -V >/dev/null 2>&1; then
    return 0
  fi
  tmp=$(mktemp -d)
  for base in \
    "https://github.com/ginuerzh/gost/releases/download/v2.11.5" \
    "https://ghproxy.net/https://github.com/ginuerzh/gost/releases/download/v2.11.5" \
    "https://mirror.ghproxy.com/https://github.com/ginuerzh/gost/releases/download/v2.11.5"; do
    url="${base}/gost-linux-${arch}-2.11.5.gz"
    if curl -fsSL --max-time 90 "$url" -o "$tmp/g.gz" 2>/dev/null; then
      if gunzip -f "$tmp/g.gz" 2>/dev/null && install -m 755 "$tmp/g" /usr/local/bin/gost 2>/dev/null; then
        /usr/local/bin/gost -V >/dev/null 2>&1 && { rm -rf "$tmp"; return 0; }
      fi
    fi
  done
  rm -rf "$tmp"
  return 1
}

install_python_socks() {
  have python3 || pkg_install python3 || return 1
  cat > /usr/local/bin/socks5d.py <<'PYEOF'
#!/usr/bin/env python3
"""SOCKS5 server with username/password auth (RFC 1928/1929) - stdlib only."""
import argparse, select, socket, struct, sys, threading

def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except Exception:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf

def reply(c, code):
    try:
        c.sendall(bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0]))
    except Exception:
        pass

def relay(a, b):
    socks = [a, b]
    try:
        while True:
            r, _, x = select.select(socks, [], socks, 900)
            if x or not r:
                return
            for s in r:
                try:
                    data = s.recv(65536)
                except Exception:
                    return
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except Exception:
        return
    finally:
        for s in socks:
            try:
                s.close()
            except Exception:
                pass

def handle(client, user, password):
    remote = None
    try:
        client.settimeout(30)
        head = recv_exact(client, 2)
        if not head or head[0] != 5:
            return
        methods = recv_exact(client, head[1])
        if methods is None:
            return
        if 2 not in methods:
            client.sendall(b"\x05\xff")
            return
        client.sendall(b"\x05\x02")
        auth = recv_exact(client, 2)
        if not auth or auth[0] != 1:
            return
        uname = recv_exact(client, auth[1])
        plen = recv_exact(client, 1)
        if uname is None or plen is None:
            return
        passwd = recv_exact(client, plen[0])
        if passwd is None:
            return
        if user is not None:
            if uname.decode("utf-8", "replace") != user or passwd.decode("utf-8", "replace") != password:
                client.sendall(b"\x01\x01")
                return
        client.sendall(b"\x01\x00")
        req = recv_exact(client, 4)
        if not req or req[0] != 5:
            return
        cmd, atyp = req[1], req[3]
        if atyp == 1:
            raw = recv_exact(client, 4)
            if raw is None:
                return
            host = socket.inet_ntoa(raw)
        elif atyp == 3:
            ln = recv_exact(client, 1)
            if ln is None:
                return
            raw = recv_exact(client, ln[0])
            if raw is None:
                return
            host = raw.decode("utf-8", "replace")
        elif atyp == 4:
            raw = recv_exact(client, 16)
            if raw is None:
                return
            host = socket.inet_ntop(socket.AF_INET6, raw)
        else:
            reply(client, 8)
            return
        pbytes = recv_exact(client, 2)
        if pbytes is None:
            return
        port = struct.unpack("!H", pbytes)[0]
        if cmd != 1:
            reply(client, 7)
            return
        try:
            remote = socket.create_connection((host, port), timeout=15)
        except Exception:
            reply(client, 5)
            return
        reply(client, 0)
        client.settimeout(None)
        remote.settimeout(None)
        relay(client, remote)
    except Exception:
        pass
    finally:
        if remote is not None:
            try:
                remote.close()
            except Exception:
                pass
        try:
            client.close()
        except Exception:
            pass

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=1080)
    ap.add_argument("--user", default=None)
    ap.add_argument("--password", default=None)
    a = ap.parse_args()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.bind, a.port))
    srv.listen(200)
    sys.stderr.write("socks5d listening on %s:%d\n" % (a.bind, a.port))
    sys.stderr.flush()
    while True:
        try:
            client, _ = srv.accept()
        except KeyboardInterrupt:
            break
        except Exception:
            continue
        threading.Thread(target=handle, args=(client, a.user, a.password), daemon=True).start()

if __name__ == "__main__":
    main()
PYEOF
  chmod 755 /usr/local/bin/socks5d.py
  return 0
}

write_unit() {
  local name="$1" desc="$2" exec="$3"
  cat > "/etc/systemd/system/${name}.service" <<EOF
[Unit]
Description=${desc}
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=${exec}
Restart=always
RestartSec=2
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable "$name" >/dev/null 2>&1 || true
  systemctl restart "$name" >/dev/null 2>&1 || true
}

start_socks() {
  # engine 1: gost (single static binary, both auth + full tcp)
  if install_gost; then
    if have_systemd; then
      write_unit "gost-socks" "GOST SOCKS5 proxy" \
        "/usr/local/bin/gost -L=socks5://${PROXY_USER}:${PROXY_PASS}@0.0.0.0:${SOCKS_PORT}"
      sleep 2
      if systemctl is-active --quiet gost-socks; then SOCKS_ENGINE="gost"; ok "SOCKS5 شغّال على ${SOCKS_PORT} (gost)"; return 0; fi
    else
      [ -f /run/gost-socks.pid ] && kill "$(cat /run/gost-socks.pid)" 2>/dev/null || true
      nohup /usr/local/bin/gost -L="socks5://${PROXY_USER}:${PROXY_PASS}@0.0.0.0:${SOCKS_PORT}" >/var/log/gost-socks.log 2>&1 &
      echo $! > /run/gost-socks.pid
      sleep 2
      if ss -lnt 2>/dev/null | grep -q ":${SOCKS_PORT}\b"; then SOCKS_ENGINE="gost"; ok "SOCKS5 شغّال على ${SOCKS_PORT} (gost)"; return 0; fi
    fi
  fi

  # engine 2: built-in python SOCKS5 (zero dependencies, always works)
  warn "gost مش متاح — هشغّل محرك SOCKS5 داخلي (بدون أي تحميل)."
  install_python_socks || return 1
  if have_systemd; then
    local pybin; pybin=$(command -v python3 || echo /usr/bin/python3)
    write_unit "socks5d" "SOCKS5 server (stdlib python)" \
      "${pybin} /usr/local/bin/socks5d.py --bind 0.0.0.0 --port ${SOCKS_PORT} --user ${PROXY_USER} --password ${PROXY_PASS}"
    sleep 2
    if systemctl is-active --quiet socks5d; then SOCKS_ENGINE="python"; ok "SOCKS5 شغّال على ${SOCKS_PORT} (python)"; return 0; fi
  else
    nohup python3 /usr/local/bin/socks5d.py --bind 0.0.0.0 --port "${SOCKS_PORT}" \
      --user "${PROXY_USER}" --password "${PROXY_PASS}" >/var/log/socks5d.log 2>&1 &
    sleep 2
    if ss -lnt 2>/dev/null | grep -q ":${SOCKS_PORT}\b"; then SOCKS_ENGINE="python"; ok "SOCKS5 شغّال على ${SOCKS_PORT} (python)"; return 0; fi
  fi
  bad "SOCKS5 مشتغلش على البورت ${SOCKS_PORT}."
  return 1
}

# ------------------------------------------------------------------ firewall
open_firewall() {
  local p
  for p in "$HTTP_PORT" "$SOCKS_PORT"; do
    if have iptables; then
      iptables -C INPUT -p tcp --dport "$p" -j ACCEPT >/dev/null 2>&1 || \
        iptables -I INPUT 1 -p tcp --dport "$p" -j ACCEPT >/dev/null 2>&1 || true
    fi
    if have nft; then
      nft list chain inet filter input >/dev/null 2>&1 && \
        nft insert rule inet filter input tcp dport "$p" accept comment "proxy-stack" >/dev/null 2>&1 || true
    fi
    if have ufw && ufw status 2>/dev/null | grep -qi "^Status: active"; then
      ufw allow "$p"/tcp >/dev/null 2>&1 || true
    fi
    if have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
      firewall-cmd --permanent --add-port="${p}"/tcp >/dev/null 2>&1 || true
      firewall-cmd --reload >/dev/null 2>&1 || true
    fi
  done
  if have netfilter-persistent; then
    netfilter-persistent save >/dev/null 2>&1 || true
  elif have iptables-save && [ -d /etc/iptables ]; then
    iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
  fi
  ok "الجدار الناري على السيرفر مفتوح (${HTTP_PORT}, ${SOCKS_PORT})."
}

# ------------------------------------------------------------------ tests
TEST_URL=""
pick_test_url() {
  local u
  for u in "https://api.ipify.org" "https://ifconfig.me/ip" "https://icanhazip.com" "http://cp.cloudflare.com/generate_204"; do
    if curl -4fsS --max-time 10 -o /dev/null "$u" 2>/dev/null; then TEST_URL="$u"; return 0; fi
  done
  TEST_URL="http://cp.cloudflare.com/generate_204"
  return 1
}

t_http() {
  curl -4fsS --noproxy '' --max-time 25 -o /dev/null -w '%{http_code}' \
    -x "http://${PROXY_USER}:${PROXY_PASS}@127.0.0.1:${HTTP_PORT}" "$TEST_URL" 2>/dev/null
}

t_socks() {
  curl -4fsS --noproxy '' --max-time 25 -o /dev/null -w '%{http_code}' \
    --socks5-hostname "${PROXY_USER}:${PROXY_PASS}@127.0.0.1:${SOCKS_PORT}" "$TEST_URL" 2>/dev/null
}

t_connect() {
  curl -4fsS --noproxy '' --max-time 25 -p -o /dev/null -w '%{http_code}' \
    -x "http://${PROXY_USER}:${PROXY_PASS}@127.0.0.1:${HTTP_PORT}" \
    "http://example.com/" 2>/dev/null
}

# checks the port from the public internet using distributed nodes
ext_check() {
  local port="$1" resp rid res ok_n bad_n i
  resp=$(curl -fsS --max-time 25 -H "Accept: application/json" \
    "https://check-host.net/check-tcp?host=${PUBLIC_IP}:${port}&max_nodes=6" 2>/dev/null) || return 2
  rid=$(printf '%s' "$resp" | python3 -c 'import sys,json;print(json.load(sys.stdin).get("request_id",""))' 2>/dev/null)
  [ -z "$rid" ] && return 2
  for i in 1 2 3 4; do
    sleep 6
    res=$(curl -fsS --max-time 25 -H "Accept: application/json" \
      "https://check-host.net/check-result/${rid}" 2>/dev/null) || continue
    set -- $(printf '%s' "$res" | python3 -c '
import sys,json
try:
    d=json.load(sys.stdin)
except Exception:
    print(0,0); raise SystemExit
okn=badn=0
for v in d.values():
    if not isinstance(v,list):
        continue
    for item in v:
        if isinstance(item,dict):
            if "error" in item: badn+=1
            else: okn+=1
        elif isinstance(item,list):
            okn+=1
print(okn,badn)
' 2>/dev/null)
    ok_n="${1:-0}"; bad_n="${2:-0}"
    [ "$ok_n" != "0" ] && { printf '%s %s' "$ok_n" "$bad_n"; return 0; }
    [ "$bad_n" != "0" ] && { printf '%s %s' "$ok_n" "$bad_n"; return 1; }
  done
  printf '0 0'
  return 2
}

run_tests() {
  pick_test_url >/dev/null 2>&1
  echo
  echo "===== اختبار الخدمات (من جوّه السيرفر) ====="

  local h s c
  h=$(t_http);  [ "$h" = "200" ] || [ "$h" = "204" ] && ok "HTTP proxy يعمل (${h})" || warn "HTTP proxy: فشل (${h:-لا رد})"
  s=$(t_socks); [ "$s" = "200" ] || [ "$s" = "204" ] && ok "SOCKS5 يعمل (${s})" || warn "SOCKS5: فشل (${s:-لا رد})"
  c=$(t_connect); [ "$c" = "200" ] && ok "CONNECT tunnel يعمل — SSH/SFTP/SCP/rsync بيعدّوا" || warn "CONNECT: فشل (${c:-لا رد})"

  echo
  echo "===== اختبار من الإنترنت (عُقد خارجية) ====="
  local r rc
  r=$(ext_check "$HTTP_PORT"); rc=$?
  if [ "$rc" = "0" ]; then
    ok "البورت ${HTTP_PORT} مفتوح من برّه (${r} عقدة نجحت)"
  elif [ "$rc" = "1" ]; then
    bad "البورت ${HTTP_PORT} مقفول من برّه — ${r}"
    ext_hint
  else
    warn "تعذّر الفحص الخارجي دلوقتي (الخدمة أو الشبكة). جرّب بعد دقيقة: bash $0 diag"
  fi

  if ss -lnt 2>/dev/null | grep -q ":${SOCKS_PORT}\b"; then
    r=$(ext_check "$SOCKS_PORT"); rc=$?
    if [ "$rc" = "0" ]; then
      ok "البورت ${SOCKS_PORT} مفتوح من برّه (${r} عقدة نجحت)"
    elif [ "$rc" = "1" ]; then
      bad "البورت ${SOCKS_PORT} مقفول من برّه — ${r}"
    else
      warn "تعذّر فحص ${SOCKS_PORT} من برّه دلوقتي."
    fi
  fi
}

ext_hint() {
  cat <<EOF

  ┌─ ليه وماذا تفعل ────────────────────────────────────────────
  │ السيرفر نفسه شغّال (الاختبار الداخلي عدّى)، لكن البورت مسدود
  │ قبل ما يوصلك. ده واحد من اتنين:
  │
  │ 1) جدار المزوّد (Security Group / Cloud Firewall):
  │    افتح ${HTTP_PORT} و ${SOCKS_PORT} TCP من لوحة الاستضافة.
  │    Contabo: Control Panel -> Firewall
  │    Hetzner: Cloud Console -> Firewalls
  │    Oracle : VCN -> Security Lists -> Ingress
  │    AWS    : EC2 -> Security Groups -> Inbound
  │
  │ 2) شبكتك انت بتمنع البورت (بعض مزودي الإنترنت بيفلتروا 3128):
  │    جرّب من شبكة تانية (موبايل هوت سبوت) أو غيّر البورت:
  │    HTTP_PORT=8443 SOCKS_PORT=1081 bash $0
  └─────────────────────────────────────────────────────────────
EOF
}

# ------------------------------------------------------------------ summary
print_summary() {
  {
    echo "══════════════════════════════════════════════════════════════"
    echo "      proxy_full_setup v${VERSION} — بيانات الاتصال"
    echo "══════════════════════════════════════════════════════════════"
    echo "  IP          : ${PUBLIC_IP}"
    echo "  PORT HTTP   : ${HTTP_PORT}   (CONNECT مفتوح لكل البورتات)"
    echo "  PORT SOCKS5 : ${SOCKS_PORT}   (المحرك: ${SOCKS_ENGINE:-غير معروف})"
    echo "  USERNAME    : ${PROXY_USER}"
    echo "  PASSWORD    : ${PROXY_PASS}"
    echo
    echo "---- روابط جاهزة ----"
    echo "  http://${PROXY_USER}:${PROXY_PASS}@${PUBLIC_IP}:${HTTP_PORT}"
    echo "  socks5://${PROXY_USER}:${PROXY_PASS}@${PUBLIC_IP}:${SOCKS_PORT}"
    echo
    echo "---- SSH / SFTP / SCP / rsync (عبر HTTP CONNECT) ----"
    echo "  ssh  -o ProxyCommand=\"ncat --proxy-type http --proxy-auth ${PROXY_USER}:${PROXY_PASS} --proxy ${PUBLIC_IP}:${HTTP_PORT} %h %p\" user@TARGET"
    echo "  sftp -o ProxyCommand=\"ncat --proxy-type http --proxy-auth ${PROXY_USER}:${PROXY_PASS} --proxy ${PUBLIC_IP}:${HTTP_PORT} %h %p\" user@TARGET"
    echo "  scp  -o ProxyCommand=\"ncat --proxy-type http --proxy-auth ${PROXY_USER}:${PROXY_PASS} --proxy ${PUBLIC_IP}:${HTTP_PORT} %h %p\" file user@TARGET:/path"
    echo
    echo "---- SSH عبر SOCKS5 ----"
    echo "  ssh -o ProxyCommand=\"ncat --proxy-type socks5 --proxy-auth ${PROXY_USER}:${PROXY_PASS} --proxy ${PUBLIC_IP}:${SOCKS_PORT} %h %p\" user@TARGET"
    echo
    echo "---- ~/.ssh/config (أسهل طريقة) ----"
    echo "  Host myvps"
    echo "      HostName TARGET_IP"
    echo "      User root"
    echo "      ServerAliveInterval 30"
    echo "      ServerAliveCountMax 5"
    echo "      ProxyCommand ncat --proxy-type http --proxy-auth ${PROXY_USER}:${PROXY_PASS} --proxy ${PUBLIC_IP}:${HTTP_PORT} %h %p"
    echo
    echo "---- curl ----"
    echo "  curl -x http://${PROXY_USER}:${PROXY_PASS}@${PUBLIC_IP}:${HTTP_PORT} https://api.ipify.org"
    echo "  curl --socks5-hostname ${PROXY_USER}:${PROXY_PASS}@${PUBLIC_IP}:${SOCKS_PORT} https://api.ipify.org"
    echo
    echo "---- الإدارة ----"
    echo "  sudo bash $0 info | test | diag | rotate | uninstall"
    echo "══════════════════════════════════════════════════════════════"
  } | tee "$INFO_FILE"
  chmod 600 "$INFO_FILE"
  echo
  ok "البيانات محفوظة في ${INFO_FILE} (root فقط)"
}

# ------------------------------------------------------------------ actions
do_install() {
  need_root
  log "proxy_full_setup v${VERSION} — بدء التثبيت"
  PUBLIC_IP=$(get_public_ip) || warn "مش قادر أجيب الـ IP العمومي."
  [ -n "$PUBLIC_IP" ] && ok "IP العمومي: ${PUBLIC_IP}"
  EXT_IFACE=$(get_iface); [ -n "$EXT_IFACE" ] && log "الانترفيس الخارجي: ${EXT_IFACE}"

  pkg_install curl ca-certificates openssl python3 >/dev/null 2>&1 || true
  load_or_create_creds

  setup_squid || warn "Squid فيه مشكلة — هكمّل بالباقي."
  start_socks || warn "SOCKS5 فيه مشكلة — HTTP شغّال لوحده."
  open_firewall

  # watchdog: يرجّع أي خدمة وقعت (كل دقيقة)
  if have systemd; then
    cat > /etc/systemd/system/proxy-watchdog.service <<'EOF'
[Unit]
Description=proxy stack watchdog
After=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'for u in squid squid3 gost-socks socks5d; do systemctl is-enabled $u >/dev/null 2>&1 || continue; systemctl is-active --quiet $u || systemctl start $u; done'
EOF
    cat > /etc/systemd/system/proxy-watchdog.timer <<'EOF'
[Unit]
Description=run proxy watchdog every minute

[Timer]
OnBootSec=60
OnUnitActiveSec=60

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now proxy-watchdog.timer >/dev/null 2>&1 || true
    ok "watchdog مثبت (كل دقيقة)."
  fi

  run_tests
  echo
  print_summary
  echo
  ok "خلص تمام ✅"
  echo "   لو البورت مقفول من برّه: bash $0 diag  →  هيقولك السبب بالظبط."
}

do_info() {
  need_root
  load_or_create_creds
  PUBLIC_IP=$(get_public_ip) || true
  if ss -lnt 2>/dev/null | grep -q ":${SOCKS_PORT}\b"; then
    if have systemctl && systemctl is-active --quiet gost-socks 2>/dev/null; then SOCKS_ENGINE="gost"
    else SOCKS_ENGINE="python"; fi
  fi
  print_summary
}

do_test() {
  need_root
  load_or_create_creds
  PUBLIC_IP=$(get_public_ip) || true
  if have systemctl && systemctl is-active --quiet gost-socks 2>/dev/null; then SOCKS_ENGINE="gost"; fi
  run_tests
}

do_diag() {
  need_root
  load_or_create_creds
  PUBLIC_IP=$(get_public_ip) || true
  echo "===== تشخيص ====="
  echo "-- الاستماع:"
  ss -lntp 2>/dev/null | grep -E ":(${HTTP_PORT}|${SOCKS_PORT})\b" || echo "   لا شيء يستمع على ${HTTP_PORT}/${SOCKS_PORT}"
  echo "-- iptables (INPUT):"
  if have iptables; then
    iptables -S INPUT 2>/dev/null | grep -E "dport (${HTTP_PORT}|${SOCKS_PORT})" || echo "   لا قاعدة مطابقة"
  else
    echo "   iptables غير موجود"
  fi
  echo "-- ufw:"
  have ufw && (ufw status 2>/dev/null | head -8) || echo "   غير موجود"
  echo "-- firewalld:"
  have firewall-cmd && (firewall-cmd --list-ports 2>/dev/null || echo "   غير شغّال") || echo "   غير موجود"
  echo "-- الخدمات:"
  if have systemctl; then
    for u in squid squid3 gost-socks socks5d proxy-watchdog.timer; do
      printf '   %-20s %s\n' "$u" "$(systemctl is-active "$u" 2>/dev/null || echo -)"
    done
  fi
  echo
  local r rc
  r=$(ext_check "$HTTP_PORT"); rc=$?
  if [ "$rc" = "0" ]; then
    ok "من الإنترنت: البورت ${HTTP_PORT} مفتوح (${r})"
  elif [ "$rc" = "1" ]; then
    bad "من الإنترنت: البورت ${HTTP_PORT} مقفول (${r})"
    ext_hint
  else
    warn "تعذّر الفحص الخارجي دلوقتي."
  fi
  if ss -lnt 2>/dev/null | grep -q ":${SOCKS_PORT}\b"; then
    r=$(ext_check "$SOCKS_PORT"); rc=$?
    if [ "$rc" = "0" ]; then ok "من الإنترنت: البورت ${SOCKS_PORT} مفتوح (${r})"
    elif [ "$rc" = "1" ]; then bad "من الإنترنت: البورت ${SOCKS_PORT} مقفول (${r})"
    else warn "تعذّر فحص ${SOCKS_PORT} من برّه دلوقتي."; fi
  fi
}

do_rotate() {
  need_root
  . "$CREDS_FILE" 2>/dev/null || true
  PROXY_USER="${PROXY_USER:-proxyuser}"
  PROXY_PASS=$(openssl rand -hex 16)
  printf 'PROXY_USER=%s\nPROXY_PASS=%s\n' "$PROXY_USER" "$PROXY_PASS" > "$CREDS_FILE"
  chmod 600 "$CREDS_FILE"
  if have htpasswd; then
    htpasswd -bc /etc/squid/passwd "$PROXY_USER" "$PROXY_PASS" >/dev/null 2>&1
    chown proxy:proxy /etc/squid/passwd 2>/dev/null || chown squid:squid /etc/squid/passwd 2>/dev/null || true
  fi
  LOCAL_SOCKS_ENGINE=""
  if have systemctl && systemctl is-active --quiet gost-socks 2>/dev/null; then
    write_unit "gost-socks" "GOST SOCKS5 proxy" "/usr/local/bin/gost -L=socks5://${PROXY_USER}:${PROXY_PASS}@0.0.0.0:${SOCKS_PORT}"
  elif have systemctl && systemctl is-active --quiet socks5d 2>/dev/null; then
    write_unit "socks5d" "SOCKS5 server (stdlib python)" "$(command -v python3 || echo /usr/bin/python3) /usr/local/bin/socks5d.py --bind 0.0.0.0 --port ${SOCKS_PORT} --user ${PROXY_USER} --password ${PROXY_PASS}"
  fi
  systemctl reload-or-restart squid 2>/dev/null || systemctl restart squid 2>/dev/null || true
  PUBLIC_IP=$(get_public_ip) || true
  print_summary
}

do_uninstall() {
  need_root
  if have systemctl; then
    systemctl disable --now gost-socks socks5d proxy-watchdog.timer 2>/dev/null || true
    rm -f /etc/systemd/system/gost-socks.service /etc/systemd/system/socks5d.service \
          /etc/systemd/system/proxy-watchdog.service /etc/systemd/system/proxy-watchdog.timer
    rm -rf /etc/systemd/system/squid.service.d
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  rm -f /usr/local/bin/gost /usr/local/bin/socks5d.py "$CREDS_FILE"
  local p
  for p in "$HTTP_PORT" "$SOCKS_PORT"; do
    iptables -D INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null || true
    nft delete rule inet filter input tcp dport "$p" accept 2>/dev/null || true
  done
  ok "تم إيقاف كل حاجة (Squid نفسه متساب منصّب — عطّله بـ: systemctl disable --now squid)"
  echo "   الباك أب موجود في /etc/squid/squid.conf.bak.*"
}

case "$ACTION" in
  install|"")  do_install ;;
  info)        do_info ;;
  test)        do_test ;;
  diag)        do_diag ;;
  rotate)      do_rotate ;;
  uninstall)   do_uninstall ;;
  *) echo "Usage: bash $0 [install|info|test|diag|rotate|uninstall]"; exit 1 ;;
esac
