#!/usr/bin/env bash
# ============================================================================
#  proxy_full_setup.sh
#  HTTP proxy (Squid, auth)  +  SOCKS5 proxy (Dante, auth)  +  watchdog
#  - CONNECT مفتوح على 22 و 443 و أي بورت (SSH / SFTP / SCP / rsync / RDP...)
#  - SOCKS5 كمسار بديل مضمون لو Squid اتعطل
#  - keep-alive طويل + إعادة تشغيل تلقائي (systemd Restart=always + cron)
#  - اختبار ذاتي حقيقي (HTTP / SOCKS5 / CONNECT->SSH) قبل ما يطبع النتيجة
#
#  التشغيل:
#     sudo bash proxy_full_setup.sh
#     sudo bash proxy_full_setup.sh info      # يطبع بيانات الاتصال المحفوظة
#     sudo bash proxy_full_setup.sh test      # يعيد الاختبارات بس
#     sudo HTTP_PORT=3128 SOCKS_PORT=1080 PROXY_USER=user PROXY_PASS=pass \
#          bash proxy_full_setup.sh
# ============================================================================
set -Eeuo pipefail
export DEBIAN_FRONTEND=noninteractive

HTTP_PORT="${HTTP_PORT:-3128}"
SOCKS_PORT="${SOCKS_PORT:-1080}"
PROXY_USER="${PROXY_USER:-proxyuser}"
PROXY_PASS="${PROXY_PASS:-$(openssl rand -hex 16 2>/dev/null || od -An -tx1 -N16 /dev/urandom | tr -d ' \n')}"
ALLOW_ANY_CONNECT="${ALLOW_ANY_CONNECT:-1}"   # 1 = CONNECT لأي بورت (ssh/sftp/rdp/mysql...)
INFO_FILE="/root/proxy-info.txt"
WATCHDOG="/usr/local/bin/proxy-watchdog.sh"
MODE="${1:-install}"

log()  { printf '\033[1;36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

have_systemd() { [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; }

# ---------------------------------------------------------------- info / test
print_summary() {
  local h_state="${HTTP_STATE:-غير معروف}"
  local s_state="${SOCKS_STATE:-غير معروف}"
  cat <<EOF

╔══════════════════════════════════════════════════════════════╗
║                 بيانات الاتصال (احفظها عندك)                  ║
╚══════════════════════════════════════════════════════════════╝
  IP         : ${PUBLIC_IP}
  PORT HTTP  : ${HTTP_PORT}    (${h_state})
  PORT SOCKS : ${SOCKS_PORT}    (${s_state})
  USERNAME   : ${PROXY_USER}
  PASSWORD   : ${PROXY_PASS}

---- روابط جاهزة ----
  HTTP proxy   : http://${PROXY_USER}:${PROXY_PASS}@${PUBLIC_IP}:${HTTP_PORT}
  SOCKS5 proxy : socks5://${PROXY_USER}:${PROXY_PASS}@${PUBLIC_IP}:${SOCKS_PORT}

---- SSH / SFTP / SCP / rsync عبر HTTP proxy (CONNECT) ----
  ssh  -o ProxyCommand="ncat --proxy-type http --proxy-auth ${PROXY_USER}:${PROXY_PASS} --proxy ${PUBLIC_IP}:${HTTP_PORT} %h %p" user@TARGET
  sftp -o ProxyCommand="ncat --proxy-type http --proxy-auth ${PROXY_USER}:${PROXY_PASS} --proxy ${PUBLIC_IP}:${HTTP_PORT} %h %p" user@TARGET
  scp  -o ProxyCommand="ncat --proxy-type http --proxy-auth ${PROXY_USER}:${PROXY_PASS} --proxy ${PUBLIC_IP}:${HTTP_PORT} %h %p" myfile user@TARGET:/path
  rsync -av -e 'ssh -o ProxyCommand="ncat --proxy-type http --proxy-auth ${PROXY_USER}:${PROXY_PASS} --proxy ${PUBLIC_IP}:${HTTP_PORT} %h %p"' mydir/ user@TARGET:/path

  (بديل 1 — netcat-openbsd: بيطلب الباسورد مرة واحدة)
  ssh -o ProxyCommand="nc -X connect -x ${PUBLIC_IP}:${HTTP_PORT} -P ${PROXY_USER} %h %p" user@TARGET

  (بديل 2 — proxychains-ng: أثبت طريقة بدون ncat)
  # /etc/proxychains4.conf ‏→ آخر سطر:
  #     http ${PUBLIC_IP} ${HTTP_PORT} ${PROXY_USER} ${PROXY_PASS}
  proxychains4 ssh user@TARGET        # أو: proxychains4 sftp user@TARGET

---- SSH عبر SOCKS5 (المسار البديل المضمون) ----
  ssh -o ProxyCommand="ncat --proxy-type socks5 --proxy-auth ${PROXY_USER}:${PROXY_PASS} --proxy ${PUBLIC_IP}:${SOCKS_PORT} %h %p" user@TARGET
  ssh -o ProxyCommand="nc -X 5 -x ${PUBLIC_IP}:${SOCKS_PORT} -P ${PROXY_USER} %h %p" user@TARGET
  # proxychains4.conf آخر سطر:  socks5 ${PUBLIC_IP} ${SOCKS_PORT} ${PROXY_USER} ${PROXY_PASS}
  proxychains4 ssh user@TARGET

---- curl ----
  curl -x http://${PROXY_USER}:${PROXY_PASS}@${PUBLIC_IP}:${HTTP_PORT} https://api.ipify.org
  curl --socks5-hostname ${PROXY_USER}:${PROXY_PASS}@${PUBLIC_IP}:${SOCKS_PORT} https://api.ipify.org

---- ~/.ssh/config على جهازك (أسهل طريقة) ----
  Host myvps
      HostName TARGET_IP
      User root
      ProxyCommand ncat --proxy-type http --proxy-auth ${PROXY_USER}:${PROXY_PASS} --proxy ${PUBLIC_IP}:${HTTP_PORT} %h %p

  بعد كده: ssh myvps   و   sftp myvps
  ملاحظة: ncat بييجي مع nmap →  apt install ncat   (أو brew install nmap)

---- الإدارة ----
  sudo bash proxy_full_setup.sh info    # يطبع البيانات دي تاني
  sudo bash proxy_full_setup.sh test    # يعيد الاختبارات
  systemctl status squid danted         # حالة الخدمات
  cat ${INFO_FILE}                      # البيانات محفوظة هنا (root فقط)

⚠ ملاحظات:
  1) افتح ${HTTP_PORT} و ${SOCKS_PORT} من جدار المزوّد كمان (Security Group / Cloud
     Firewall في لوحة الاستضافة) — iptables لوحدها مش كفاية.
  2) البروكسي محمي بـ يوزر/باسورد — أي حد يعرفهم بيعدّي، خلي الباسورد قوي.
  3) الإعدادات: /etc/squid/squid.conf و /etc/danted.conf
     (نسخة احتياطية .bak.<timestamp> محفوظة جنبهم قبل أي تعديل)
  4) watchdog بيفحص كل دقيقة ويعيد تشغيل أي خدمة وقعت تلقائيًا → الاتصال الجديد
     بيشتغل فورًا من غير ما تعمل حاجة. الاتصال المقطوع بالفعل بيعيد المحاولة من العميل.
EOF
}

if [ "$MODE" = "info" ]; then
  [ -f "$INFO_FILE" ] || die "مفيش بيانات محفوظة. شغّل: sudo bash $0"
  PUBLIC_IP="$(sed -n 's/^IP=//p' "$INFO_FILE" | head -n1)"
  HTTP_PORT="$(sed -n 's/^PORT_HTTP=//p' "$INFO_FILE" | head -n1)"
  SOCKS_PORT="$(sed -n 's/^PORT_SOCKS=//p' "$INFO_FILE" | head -n1)"
  PROXY_USER="$(sed -n 's/^USER_PROXY=//p' "$INFO_FILE" | head -n1)"
  PROXY_PASS="$(sed -n 's/^PASSWORD=//p' "$INFO_FILE" | head -n1)"
  HTTP_PORT="${HTTP_PORT:-3128}"; SOCKS_PORT="${SOCKS_PORT:-1080}"
  if ss -lntH 2>/dev/null | awk '{print $4}' | grep -q ":${HTTP_PORT}\$"; then HTTP_STATE="يعمل ✅"; else HTTP_STATE="متوقف ❌"; fi
  if ss -lntH 2>/dev/null | awk '{print $4}' | grep -q ":${SOCKS_PORT}\$"; then SOCKS_STATE="يعمل ✅"; else SOCKS_STATE="متوقف ❌"; fi
  print_summary
  exit 0
fi

if [ "$MODE" = "test" ]; then
  [ -f "$INFO_FILE" ] || die "مفيش بيانات محفوظة. شغّل السكربت الأول."
  HTTP_PORT="$(sed -n 's/^PORT_HTTP=//p' "$INFO_FILE" | head -n1)"
  SOCKS_PORT="$(sed -n 's/^PORT_SOCKS=//p' "$INFO_FILE" | head -n1)"
  PROXY_USER="$(sed -n 's/^USER_PROXY=//p' "$INFO_FILE" | head -n1)"
  PROXY_PASS="$(sed -n 's/^PASSWORD=//p' "$INFO_FILE" | head -n1)"
  PUBLIC_IP="$(sed -n 's/^IP=//p' "$INFO_FILE" | head -n1)"
  HTTP_PORT="${HTTP_PORT:-3128}"; SOCKS_PORT="${SOCKS_PORT:-1080}"
  RUN_TEST=1
fi

# ---------------------------------------------------------------- tests
do_tests() {
  local fail=0
  echo
  echo "===== اختبار الخدمات ====="

  if curl -fsS --max-time 25 --proxy "http://${PROXY_USER}:${PROXY_PASS}@127.0.0.1:${HTTP_PORT}" \
        https://api.ipify.org >/dev/null 2>&1; then
    ok "HTTP proxy يعمل  (https عبر CONNECT)"
  else
    warn "HTTP proxy: فحص https فشل"
    fail=1
  fi

  if curl -fsS --max-time 25 --socks5-hostname "${PROXY_USER}:${PROXY_PASS}@127.0.0.1:${SOCKS_PORT}" \
        https://api.ipify.org >/dev/null 2>&1; then
    ok "SOCKS5 يعمل (user/pass)"
  else
    warn "SOCKS5: فحص فشل"
    fail=1
  fi

  # CONNECT tunnel إلى بورت SSH — الاختبار المهم
  local out=""
  if command -v python3 >/dev/null 2>&1; then
    cat > /tmp/_connect_test.py <<'PYEOF'
import base64, socket, sys
hp, port, user, pw = sys.argv[1:5]
def attempt(t, p):
    s = socket.create_connection((hp, int(port)), 10)
    s.settimeout(8)
    cred = base64.b64encode(("%s:%s" % (user, pw)).encode()).decode()
    req = "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\nProxy-Authorization: Basic %s\r\n\r\n" % (t, p, t, p, cred)
    s.sendall(req.encode())
    head = s.recv(4096).split(b"\r\n")[0].decode(errors="replace")
    banner = b""
    if " 200" in head:
        try:
            banner = s.recv(200)
        except Exception:
            pass
    s.close()
    return head, banner
for t, p in (("ssh.github.com", "443"), ("github.com", "22")):
    try:
        head, banner = attempt(t, p)
    except Exception as e:
        print("ERR %s:%s %s" % (t, p, e)); continue
    print("TARGET %s:%s | %s | %r" % (t, p, head, banner[:70]))
    if " 200" in head:
        break
PYEOF
    out="$(timeout 30 python3 /tmp/_connect_test.py 127.0.0.1 "$HTTP_PORT" "$PROXY_USER" "$PROXY_PASS" 2>&1 || true)"
  fi

  if printf '%s' "$out" | grep -q '| HTTP/1\.[01] 200'; then
    ok "CONNECT -> SSH يعمل (tunnel مفتوح على بورت 22/443 — SSH/SFTP/SCP/rsync بيعدّوا)"
    printf '%s\n' "$out" | grep -o 'TARGET [^|]*' | sed 's/^/     /' | head -n2
  elif printf '%s' "$out" | grep -q '| HTTP/1\.[01] 4'; then
    warn "CONNECT refused من البروكسي: $(printf '%s' "$out" | head -n1)"
    fail=1
  elif [ -z "$out" ]; then
    warn "CONNECT: مش قادر أختبر من هنا (مفيش python3) — جرّب من جهازك الأمر اللي فوق"
  else
    warn "CONNECT: $(printf '%s' "$out" | head -n1)"
  fi

  echo
  return 0
}

if [ "${RUN_TEST:-0}" = "1" ]; then do_tests; echo; exit 0; fi

# ---------------------------------------------------------------- pre-checks
if [ "${RUN_TEST:-0}" != "1" ]; then
  [ "$(id -u)" -eq 0 ] || die "لازم root: sudo bash $0"
fi

case "$MODE" in
  -h|--help|help)
    sed -n '1,20p' "$0"; exit 0 ;;
esac

if [ "$MODE" = "uninstall" ]; then
  log "إيقاف الخدمات..."
  if have_systemd; then
    systemctl disable --now squid  >/dev/null 2>&1 || true
    systemctl disable --now danted >/dev/null 2>&1 || true
    systemctl disable --now 3proxy >/dev/null 2>&1 || true
    rm -rf /etc/systemd/system/squid.service.d /etc/systemd/system/danted.service.d /etc/systemd/system/3proxy.service.d
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  for n in squid danted 3proxy; do
    for pid in $(pgrep -x "$n" 2>/dev/null); do kill "$pid" 2>/dev/null || true; done
  done
  command -v crontab >/dev/null 2>&1 && { crontab -l 2>/dev/null | grep -v 'proxy-watchdog.sh' | crontab - 2>/dev/null || true; }
  rm -f "$WATCHDOG" /root/proxy-info.txt
  for prt in "$HTTP_PORT" "$SOCKS_PORT"; do
    while iptables -C INPUT -p tcp --dport "$prt" -j ACCEPT 2>/dev/null; do
      iptables -D INPUT -p tcp --dport "$prt" -j ACCEPT 2>/dev/null || break
    done
  done
  ok "تم الإيقاف. الإعدادات القديمة محفوظة في /etc/squid/squid.conf.bak.* و /etc/danted.conf.bak.* (لو عايز ترجعها)."
  exit 0
fi
command -v apt-get >/dev/null 2>&1 || die "السكربت ده لـ Ubuntu/Debian فقط (محتاج apt)."
[ -f /etc/debian_version ] || warn "مش Debian/Ubuntu رسمي — هحاول أكمل على أي حال."

# ---------------------------------------------------------------- packages
log "تحديث الحزم وتثبيت المطلوب..."
apt-get update -qq || warn "تحديث الحزم فشل — هحاول أكمل بالمتاح."
apt-get install -y -qq squid apache2-utils curl openssl iptables ca-certificates \
  iproute2 net-tools procps cron >/dev/null 2>&1 || die "تثبيت الحزم الأساسية فشل."

DANTE_OK=0
if ! command -v danted >/dev/null 2>&1; then
  apt-get install -y -qq dante-server >/dev/null 2>&1 && DANTE_OK=1 || DANTE_OK=0
else
  DANTE_OK=1
fi
[ "$DANTE_OK" = 1 ] && ok "Dante (SOCKS5) متاح." || warn "Dante مش متاح — هجرب 3proxy كبديل."

# ---------------------------------------------------------------- public ip
PUBLIC_IP="$(curl -4fsS --max-time 15 https://api.ipify.org 2>/dev/null || true)"
[ -z "$PUBLIC_IP" ] && PUBLIC_IP="$(curl -4fsS --max-time 15 https://ifconfig.me/ip 2>/dev/null || true)"
[ -z "$PUBLIC_IP" ] && PUBLIC_IP="$(curl -4fsS --max-time 15 https://ipinfo.io/ip 2>/dev/null || true)"
if [ -z "$PUBLIC_IP" ]; then
  warn "مش عارف أجيب الـ IP العمومي — هستخدم IP الجهاز."
  PUBLIC_IP="$(ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -n1)"
fi
[ -n "$PUBLIC_IP" ] || die "مش لاقي IP للجهاز."
ok "IP العمومي: $PUBLIC_IP"

IFACE="$(ip -o route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')"
[ -n "$IFACE" ] || IFACE="$(ip -o link show up | awk -F': ' 'NR==2{print $2}')"
[ -n "$IFACE" ] || IFACE="eth0"
log "الانترفيس الخارجي: $IFACE"

# ---------------------------------------------------------------- squid auth
log "توليد مستخدم/باسورد للبروكسي..."
htpasswd -bc /etc/squid/passwd "$PROXY_USER" "$PROXY_PASS" >/dev/null 2>&1 \
  || die "htpasswd فشل."
if id proxy >/dev/null 2>&1; then chown proxy:proxy /etc/squid/passwd; fi
chmod 640 /etc/squid/passwd

NCSA=""
for p in /usr/lib/squid/basic_ncsa_auth /usr/lib64/squid/basic_ncsa_auth \
         /usr/libexec/squid/basic_ncsa_auth; do
  [ -x "$p" ] && NCSA="$p" && break
done
[ -n "$NCSA" ] || die "basic_ncsa_auth مش موجود — تثبيت squid ناقص."

# ---------------------------------------------------------------- squid conf
SQUID_BAK=""
if [ -f /etc/squid/squid.conf ]; then
  SQUID_BAK="/etc/squid/squid.conf.bak.$(date +%s)"
  cp -f /etc/squid/squid.conf "$SQUID_BAK"
fi

{
  echo "# ---- generated by proxy_full_setup.sh  $(date -Is) ----"
  echo "http_port 0.0.0.0:${HTTP_PORT}"
  echo "visible_hostname private-proxy"
  echo "cache deny all"
  echo "shutdown_lifetime 2 seconds"
  echo
  echo "auth_param basic program ${NCSA} /etc/squid/passwd"
  echo "auth_param basic realm PrivateProxy"
  echo "auth_param basic credentialsttl 24 hours"
  echo "auth_param basic casesensitive on"
  if id proxy >/dev/null 2>&1; then
    echo "cache_effective_user proxy"
    echo "cache_effective_group proxy"
  fi
  echo
  echo "acl authenticated proxy_auth REQUIRED"
  echo "acl CONNECT method CONNECT"
  if [ "$ALLOW_ANY_CONNECT" = "1" ]; then
    echo "acl Safe_ports port 1-65535"
  else
    echo "acl Safe_ports port 80 21 443 22 2222 25 465 587 873 1080 3128 3389 3306 5432 8080 8443 9001-9100"
  fi
  echo "acl SSL_ports port 443 22 2222"
  echo
  echo "http_access deny !Safe_ports"
  if [ "$ALLOW_ANY_CONNECT" != "1" ]; then
    echo "http_access deny CONNECT !SSL_ports"
  fi
  echo "http_access allow authenticated"
  echo "http_access deny all"
  echo
  echo "# ---- keep-alive / no idle drop ----"
  echo "client_idle_pconn_timeout 30 minutes"
  echo "server_idle_pconn_timeout 30 minutes"
  echo "persistent_request_timeout 2 minutes"
  echo "read_timeout 30 minutes"
  echo "request_timeout 5 minutes"
  echo "connect_timeout 30 seconds"
  echo "forward_timeout 30 minutes"
  echo "half_closed_clients off"
  echo "via off"
  echo "forwarded_for delete"
} > /etc/squid/squid.conf

log "فحص صلاحية إعدادات Squid..."
if ! squid -k parse >/tmp/squid-parse.log 2>&1; then
  tail -n 15 /tmp/squid-parse.log >&2
  if [ -n "${SQUID_BAK:-}" ]; then cp -f "$SQUID_BAK" /etc/squid/squid.conf && warn "رجّعت نسختك القديمة: $SQUID_BAK"; fi
  die "إعدادات Squid فيها خطأ — الخدمة لم تُلمس."
fi
ok "إعدادات Squid سليمة."

# ---------------------------------------------------------------- systemd drop-ins
make_dropin() {
  local svc="$1"
  [ -d "/etc/systemd/system/${svc}.service.d" ] || mkdir -p "/etc/systemd/system/${svc}.service.d"
  cat > "/etc/systemd/system/${svc}.service.d/restart.conf" <<'EOF'
[Service]
Restart=always
RestartSec=3
LimitNOFILE=65535
EOF
}

# ---------------------------------------------------------------- start squid
start_squid() {
  if have_systemd && systemctl list-unit-files 2>/dev/null | grep -q '^squid\.service'; then
    make_dropin squid
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable squid >/dev/null 2>&1 || true
    systemctl restart squid >/dev/null 2>&1 || true
    sleep 2
    systemctl is-active --quiet squid && return 0 || return 1
  fi
  # no systemd (container) -> run directly
  if pgrep -f 'squid -f /etc/squid/squid.conf' >/dev/null 2>&1; then return 0; fi
  mkdir -p /var/log/squid /var/spool/squid
  nohup /usr/sbin/squid -f /etc/squid/squid.conf -N -C >/var/log/squid/manual.log 2>&1 &
  disown || true
  sleep 3
  ss -lntH 2>/dev/null | awk '{print $4}' | grep -q ":${HTTP_PORT}\$"
}

# ---------------------------------------------------------------- socks5 (dante)
setup_dante() {
  # حساب نظامي للمصادقة (نفس اليوزر/الباسورد) — shell ممنوع للدخول
  if ! id "$PROXY_USER" >/dev/null 2>&1; then
    useradd -M -s /usr/sbin/nologin "$PROXY_USER" 2>/dev/null || useradd -M -s /bin/false "$PROXY_USER"
  fi
  echo "${PROXY_USER}:${PROXY_PASS}" | chpasswd

  cat > /etc/pam.d/dante <<'EOF'
auth    required    pam_unix.so
account required    pam_unix.so
EOF

  [ -f /etc/danted.conf ] && cp -f /etc/danted.conf "/etc/danted.conf.bak.$(date +%s)"
  cat > /etc/danted.conf <<EOF
# ---- generated by proxy_full_setup.sh ----
logoutput: syslog
internal: 0.0.0.0 port = ${SOCKS_PORT}
external: ${IFACE}
socksmethod: username
clientmethod: none
user.privileged: root
user.unprivileged: nobody
timeout.negotiate: 0
timeout.io: 0
timeout.tcp_fin: 0
timeout.connect: 0
client pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    log: error
}
socks pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    command: bind connect udp.associate udp.bind
    log: error
    socksmethod: username
}
socks block {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    log: connect error
}
EOF

  _start_danted() {
    if have_systemd; then
      make_dropin danted
      systemctl daemon-reload >/dev/null 2>&1 || true
      systemctl enable danted >/dev/null 2>&1 || true
      systemctl restart danted >/dev/null 2>&1 || true
      sleep 2
      systemctl is-active --quiet danted && return 0 || return 1
    fi
    pgrep -x danted >/dev/null 2>&1 && return 0
    nohup /usr/sbin/danted -D >/var/log/danted-manual.log 2>&1 &
    disown || true
    sleep 2
    pgrep -x danted >/dev/null 2>&1
  }

  # فحص الإعدادات الأول
  if command -v danted >/dev/null 2>&1; then
    danted -V >/tmp/danted-check.log 2>&1 || warn "تحذير في إعدادات danted: $(tail -n 2 /tmp/danted-check.log | tr '\n' ' ')"
  fi

  _start_danted && return 0

  # محاولة تانية: external وایدكارد (لو اسم الانترفيس مش مطابق)
  warn "Dante ماشتغلش بالانترفيس ${IFACE} — بجرب external: 0.0.0.0"
  sed -i 's/^external:.*/external: 0.0.0.0/' /etc/danted.conf 2>/dev/null || true
  _start_danted && return 0
  return 1
}

setup_3proxy() {
  command -v 3proxy >/dev/null 2>&1 || apt-get install -y -qq 3proxy >/dev/null 2>&1 || return 1
  mkdir -p /etc/3proxy
  cat > /etc/3proxy/3proxy.cfg <<EOF
nserver 1.1.1.1
nserver 8.8.8.8
nscache 65536
timeouts 1 5 30 60 180 1800 15 60
auth strong
users ${PROXY_USER}:CL:${PROXY_PASS}
allow *
socks -p${SOCKS_PORT} -i0.0.0.0
EOF
  if have_systemd && systemctl list-unit-files 2>/dev/null | grep -q '^3proxy\.service'; then
    make_dropin 3proxy
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable 3proxy >/dev/null 2>&1 || true
    systemctl restart 3proxy >/dev/null 2>&1 || true
    sleep 2
    systemctl is-active --quiet 3proxy && return 0 || return 1
  fi
  pgrep -x 3proxy >/dev/null 2>&1 && return 0
  nohup /usr/bin/3proxy /etc/3proxy/3proxy.cfg >/var/log/3proxy.log 2>&1 &
  disown || true
  sleep 2
  pgrep -x 3proxy >/dev/null 2>&1
}

# ---------------------------------------------------------------- firewall
open_port() {
  local p="$1"
  if ! iptables -C INPUT -p tcp --dport "$p" -j ACCEPT 2>/dev/null; then
    iptables -I INPUT 1 -p tcp --dport "$p" -j ACCEPT 2>/dev/null || true
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "$p/tcp" >/dev/null 2>&1 || true
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${p}/tcp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

# ---------------------------------------------------------------- tests

# ---------------------------------------------------------------- watchdog
install_watchdog() {
  cat > "$WATCHDOG" <<EOS
#!/usr/bin/env bash
# proxy-watchdog.sh — يعيد تشغيل أي خدمة وقعت
set -uo pipefail
HTTP_PORT=${HTTP_PORT}
SOCKS_PORT=${SOCKS_PORT}
running() { ss -lntH 2>/dev/null | awk '{print \$4}' | grep -q ":\${1}\\$"; }

if ! running "\$HTTP_PORT"; then
  if [ -d /run/systemd/system ]; then systemctl restart squid >/dev/null 2>&1
  else nohup /usr/sbin/squid -f /etc/squid/squid.conf -N -C >/dev/null 2>&1 & fi
fi

if ! running "\$SOCKS_PORT"; then
  if [ -d /run/systemd/system ] && systemctl list-unit-files 2>/dev/null | grep -q '^danted\.service'; then
    systemctl restart danted >/dev/null 2>&1
  elif command -v danted >/dev/null 2>&1; then
    nohup /usr/sbin/danted -D >/dev/null 2>&1 &
  elif [ -x /usr/bin/3proxy ]; then
    nohup /usr/bin/3proxy /etc/3proxy/3proxy.cfg >/dev/null 2>&1 &
  fi
fi
EOS
  chmod 755 "$WATCHDOG"

  if command -v crontab >/dev/null 2>&1; then
    ( crontab -l 2>/dev/null | grep -v 'proxy-watchdog.sh'; \
      echo "* * * * * $WATCHDOG >/dev/null 2>&1" ) | crontab - 2>/dev/null || true
    ok "watchdog مثبت (كل دقيقة)."
  else
    warn "cron مش موجود — الاعتماد على systemd Restart=always بس."
  fi
}

# ================================================================ run install
mkdir -p /var/log/squid /var/spool/squid

log "تشغيل Squid..."
SQUID_UP=0
if start_squid; then SQUID_UP=1; ok "Squid شغّال على ${HTTP_PORT}"; else warn "Squid مشتغلش."; fi

log "تشغيل SOCKS5..."
SOCKS_UP=0
if [ "$DANTE_OK" = 1 ] && setup_dante; then
  SOCKS_UP=1; ok "SOCKS5 (Dante) شغّال على ${SOCKS_PORT}"
elif setup_3proxy; then
  SOCKS_UP=1; ok "SOCKS5 (3proxy) شغّال على ${SOCKS_PORT}"
else
  warn "SOCKS5 مشتغلش — HTTP proxy بس متاح."
fi

log "فتح المنافذ في الجدار الناري..."
open_port "$HTTP_PORT"
[ "$SOCKS_UP" = 1 ] && open_port "$SOCKS_PORT"
if command -v netfilter-persistent >/dev/null 2>&1; then
  netfilter-persistent save >/dev/null 2>&1 || true
elif command -v iptables-save >/dev/null 2>&1; then
  mkdir -p /etc/iptables && iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
fi

install_watchdog
do_tests || true

# ---------------------------------------------------------------- save + print
BASIC_AUTH="$(printf '%s:%s' "$PROXY_USER" "$PROXY_PASS" | base64 | tr -d '\n')"

cat > "$INFO_FILE" <<EOF
# ================= بيانات البروكسي =================
# تاريخ الإنشاء: $(date -Is)
IP=${PUBLIC_IP}
PORT_HTTP=${HTTP_PORT}
PORT_SOCKS=${SOCKS_PORT}
USER_PROXY=${PROXY_USER}
PASSWORD=${PROXY_PASS}
# ====================================================
EOF
chmod 600 "$INFO_FILE"

if [ "$SQUID_UP" = 1 ]; then HTTP_STATE="يعمل ✅"; else HTTP_STATE="متوقف ❌"; fi
if [ "$SOCKS_UP" = 1 ]; then SOCKS_STATE="يعمل ✅"; else SOCKS_STATE="متوقف ❌"; fi

print_summary

if [ "$SQUID_UP" = 1 ]; then
  ok "خلص تمام ✅ (البيانات محفوظة في ${INFO_FILE})"
else
  die "Squid مشتغلش — راجع: journalctl -u squid -n 40 (أو /var/log/squid/manual.log)"
fi
