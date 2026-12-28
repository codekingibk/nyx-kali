#!/usr/bin/env bash
# NYX Kali box entrypoint: prepares the desktop user, starts Xvnc (:1, localhost only),
# the LXDE session, websockify/noVNC, and the Node gateway on $PORT.
set -euo pipefail

KALI_USER="${KALI_USER:-nyx}"
KALI_PASSWORD="${KALI_PASSWORD:-}"
KALI_TOKEN="${KALI_TOKEN:-}"
KALI_GEOMETRY="${KALI_GEOMETRY:-1280x800}"
KALI_DEPTH="${KALI_DEPTH:-24}"
KALI_DISPLAY=":1"
DISPLAY_NUM=1
RFB_PORT=5901
WEBSOCKIFY_PORT=6080
PORT="${PORT:-8080}"
HOME_DIR="/home/${KALI_USER}"
GATEWAY="/opt/nyx-kali/gateway/server.mjs"

log() { echo "[nyx-kali $(date -u +%H:%M:%S)] $*"; }

if [ -z "$KALI_PASSWORD" ]; then
  KALI_PASSWORD="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20)"
  log "KALI_PASSWORD unset; generated one for this boot: ${KALI_PASSWORD}"
fi
if [ -z "$KALI_TOKEN" ]; then
  KALI_TOKEN="$(tr -dc 'a-f0-9' </dev/urandom | head -c 48)"
  log "KALI_TOKEN unset; generated one for this boot: ${KALI_TOKEN}"
fi
export KALI_USER KALI_PASSWORD KALI_TOKEN KALI_HOME="$HOME_DIR" KALI_DISPLAY KALI_GEOMETRY KALI_DEPTH PORT

# Sanitise inputs that end up in shell config.
case "$KALI_USER" in
  *[!a-z0-9_-]*|"") echo "invalid KALI_USER" >&2; exit 1 ;;
esac

if ! command -v Xvnc >/dev/null 2>&1; then
  log "Xvnc missing from image"; exit 1
fi
if ! command -v node >/dev/null 2>&1; then
  log "node missing from image"; exit 1
fi

# --- file capabilities ------------------------------------------------------------------
# Render runs containers with NoNewPrivs=1, and the kernel refuses to exec any file that
# carries file capabilities under that flag (nmap's wrapper dies with "Operation not
# permitted"). The image build strips the xattr, but containerd's overlay has been seen to
# surface the lower layer's capability on the running container anyway, and root here has
# no CAP_SETFCAP so `setcap -r` cannot run. Strip at boot by copy-replacing each capped
# file with a fresh inode: plain `cp` does not copy xattrs, and rename(2) swaps it in.
strip_file_caps() {
  local list count=0 failed=0 f rest tmp
  list="$(getcap -r /usr/bin /usr/sbin /usr/lib /usr/libexec /opt 2>/dev/null || true)"
  if [ -z "$list" ]; then
    log "file caps: none present"
    return 0
  fi
  while read -r f rest; do
    [ -n "$f" ] && [ -f "$f" ] || continue
    tmp="${f}.nyx-cap-strip.$$"
    if cp -f "$f" "$tmp" 2>/dev/null \
      && chmod --reference="$f" "$tmp" 2>/dev/null \
      && chown --reference="$f" "$tmp" 2>/dev/null \
      && mv -f "$tmp" "$f" 2>/dev/null; then
      count=$((count + 1))
      log "file caps: stripped ${f} (${rest})"
    else
      rm -f "$tmp" 2>/dev/null || true
      failed=$((failed + 1))
      log "file caps: WARN could not strip ${f}"
    fi
  done <<EOF
${list}
EOF
  log "file caps: stripped=${count} failed=${failed}"
  if command -v nmap >/dev/null 2>&1; then
    log "nmap check: $(nmap -V 2>&1 | head -n 1)"
  fi
}
strip_file_caps

# --- desktop user -----------------------------------------------------------------
if ! id -u "$KALI_USER" >/dev/null 2>&1; then
  useradd -m -d "$HOME_DIR" -s /bin/bash "$KALI_USER"
fi
usermod -aG sudo "$KALI_USER" 2>/dev/null || true
if getent group kali >/dev/null 2>&1; then usermod -aG kali "$KALI_USER" 2>/dev/null || true; fi
if getent group audio >/dev/null 2>&1; then usermod -aG audio "$KALI_USER" 2>/dev/null || true; fi
echo "${KALI_USER}:${KALI_PASSWORD}" | chpasswd
cat > /etc/sudoers.d/90-nyx-kali <<EOF
${KALI_USER} ALL=(ALL) NOPASSWD:ALL
EOF
chmod 440 /etc/sudoers.d/90-nyx-kali

UID_NUM="$(id -u "$KALI_USER")"
GID_NUM="$(id -g "$KALI_USER")"
install -d -o "$UID_NUM" -g "$GID_NUM" -m 700 "$HOME_DIR"
for d in Desktop Downloads .config .config/pcmanfm .config/pcmanfm/LXDE .config/openbox .local .local/share; do
  install -d -o "$UID_NUM" -g "$GID_NUM" "$HOME_DIR/$d"
done

# Minimal shell profile so interactive `bash -lc` lands on the desktop display.
if ! grep -q 'NYX KALI BOX' "$HOME_DIR/.bashrc" 2>/dev/null; then
  cat >> "$HOME_DIR/.bashrc" <<'EOF'

# --- NYX KALI BOX ---
export DISPLAY="${KALI_DISPLAY:-:1}"
export BROWSER=firefox-esr
export TERM=xterm-256color
EOF
  chown "$UID_NUM:$GID_NUM" "$HOME_DIR/.bashrc"
fi

# LXDE terminal / panel defaults.
cat > "$HOME_DIR/.config/pcmanfm/LXDE/pcmanfm.conf" <<EOF
[config]
bm_open_method=0
single_click=0

[desktop]
wallpaper_mode=fit
wallpaper_common=1
wallpaper=$(ls /opt/nyx-kali/wallpaper/default.* 2>/dev/null | head -n 1 || true)
desktop_bg=#0a101c
desktop_fg=#e8e3d6
show_documents=0
show_trash=1
EOF
chown -R "$UID_NUM:$GID_NUM" "$HOME_DIR/.config"

mkdir -p "/run/user/${UID_NUM}"
chown "$UID_NUM:$GID_NUM" "/run/user/${UID_NUM}"
chmod 700 "/run/user/${UID_NUM}"

# --- Xvnc on localhost only -------------------------------------------------------
rm -f "/tmp/.X${DISPLAY_NUM}-lock" "/tmp/.X11-unix/X${DISPLAY_NUM}" 2>/dev/null || true
mkdir -p /tmp/.X11-unix
chmod 1777 /tmp/.X11-unix

log "starting Xvnc ${KALI_DISPLAY} ${KALI_GEOMETRY}x${KALI_DEPTH} (localhost:${RFB_PORT})"
runuser -u "$KALI_USER" -- env HOME="$HOME_DIR" Xvnc ":${DISPLAY_NUM}" \
  -geometry "$KALI_GEOMETRY" -depth "$KALI_DEPTH" \
  -rfbport "$RFB_PORT" -localhost -SecurityTypes None -AlwaysShared \
  -desktop "NYX-KALI" -nolisten tcp >/tmp/xvnc.log 2>&1 &
XVNC_PID=$!

for i in $(seq 1 150); do
  if ! kill -0 "$XVNC_PID" 2>/dev/null; then
    log "Xvnc exited early"; cat /tmp/xvnc.log >&2 || true; exit 1
  fi
  if [ -S "/tmp/.X11-unix/X${DISPLAY_NUM}" ]; then break; fi
  sleep 0.1
done
if [ ! -S "/tmp/.X11-unix/X${DISPLAY_NUM}" ]; then
  log "X socket never appeared"; cat /tmp/xvnc.log >&2 || true; exit 1
fi

# --- desktop session --------------------------------------------------------------
log "starting LXDE session"
runuser -u "$KALI_USER" -- env HOME="$HOME_DIR" KALI_DISPLAY="$KALI_DISPLAY" /usr/local/bin/nyx-session >/tmp/session.log 2>&1 &
SESSION_PID=$!

# --- websockify / noVNC on localhost ----------------------------------------------
log "starting websockify/noVNC on 127.0.0.1:${WEBSOCKIFY_PORT}"
runuser -u "$KALI_USER" -- env HOME="$HOME_DIR" websockify --web /usr/share/novnc \
  "127.0.0.1:${WEBSOCKIFY_PORT}" "127.0.0.1:${RFB_PORT}" >/tmp/websockify.log 2>&1 &
WS_PID=$!

# --- Node gateway ----------------------------------------------------------------
log "starting gateway on 0.0.0.0:${PORT} as ${KALI_USER}"
runuser -u "$KALI_USER" -- env HOME="$HOME_DIR" \
  KALI_USER="$KALI_USER" KALI_PASSWORD="$KALI_PASSWORD" KALI_TOKEN="$KALI_TOKEN" \
  KALI_HOME="$HOME_DIR" KALI_DISPLAY="$KALI_DISPLAY" KALI_GEOMETRY="$KALI_GEOMETRY" \
  WEBSOCKIFY_PORT="$WEBSOCKIFY_PORT" PORT="$PORT" \
  node "$GATEWAY" >/tmp/gateway.log 2>&1 &
GW_PID=$!

shutdown() {
  log "shutting down"
  for pid in "$GW_PID" "$WS_PID" "$SESSION_PID" "$XVNC_PID"; do
    kill "$pid" 2>/dev/null || true
  done
  sleep 0.5
  for pid in "$GW_PID" "$WS_PID" "$SESSION_PID" "$XVNC_PID"; do
    kill -9 "$pid" 2>/dev/null || true
  done
  exit 0
}
trap shutdown TERM INT

# Supervisor loop: any core process dying brings the box down so Render restarts it clean.
for i in $(seq 1 60); do
  if ! kill -0 "$GW_PID" 2>/dev/null; then
    log "gateway exited; log:"; cat /tmp/gateway.log >&2 || true; shutdown; exit 1
  fi
  if curl -fsS "http://127.0.0.1:${PORT}/api/health" >/dev/null 2>&1; then log "gateway healthy"; break; fi
  sleep 0.25
done

log "ready: GUI on :${PORT} (login required) · exec API on :${PORT}/api/exec"
while true; do
  sleep 2
  if ! kill -0 "$XVNC_PID" 2>/dev/null; then
    log "Xvnc died; exiting for restart"; cat /tmp/xvnc.log >&2 || true; kill "$GW_PID" "$WS_PID" "$SESSION_PID" 2>/dev/null || true; exit 1
  fi
  if ! kill -0 "$GW_PID" 2>/dev/null; then
    log "gateway died; exiting for restart"; cat /tmp/gateway.log >&2 || true; kill "$XVNC_PID" "$WS_PID" "$SESSION_PID" 2>/dev/null || true; exit 1
  fi
  if ! kill -0 "$WS_PID" 2>/dev/null; then
    log "websockify died; exiting for restart"; cat /tmp/websockify.log >&2 || true; kill "$XVNC_PID" "$GW_PID" "$SESSION_PID" 2>/dev/null || true; exit 1
  fi
done
