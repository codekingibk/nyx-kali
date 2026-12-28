# syntax=docker/dockerfile:1
FROM kalilinux/kali-rolling

LABEL org.opencontainers.image.source="https://github.com/codekingibk/nyx-kali"
LABEL org.opencontainers.image.description="NYX Kali Linux desktop: LXDE + TigerVNC + noVNC + authenticated exec gateway"
LABEL org.opencontainers.image.version="1.1.0"

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    KALI_USER=nyx \
    KALI_HOME=/home/nyx \
    KALI_GEOMETRY=1280x800 \
    KALI_DEPTH=24 \
    PORT=8080

# One resolver pass: core packages must exist in kali-rolling; optional packages are
# added only when the repo actually carries them so a rolling rename can't break the build.
RUN apt-get update \
 && PKGS="kali-desktop-base kali-menu lxde-core lxterminal lxpolkit pcmanfm dbus-x11 \
      tigervnc-standalone-server novnc websockify \
      xterm x11-utils x11-xserver-utils xdotool wmctrl scrot \
      adwaita-icon-theme hicolor-icon-theme fonts-dejavu-core fonts-liberation \
      nodejs git curl wget jq nano less procps psmisc iproute2 iputils-ping net-tools \
      ca-certificates openssl python3 python3-pip \
      nmap masscan dnsutils whois traceroute netcat-traditional ncat tcpdump tshark arp-scan \
      whatweb theharvester dnsrecon dnsenum smbclient enum4linux ldap-utils onesixtyone snmp \
      nbtscan macchanger sslscan \
      sqlmap nikto gobuster dirb ffuf wfuzz hydra john hashcat medusa crunch cewl wordlists \
      aircrack-ng bettercap hcxdumptool hcxtools reaver bully pixiewps \
      radare2 gdb binwalk foremost libimage-exiftool-perl steghide sleuthkit chntpw testdisk \
      mitmproxy python3-pwntools patchelf apktool firefox-esr" \
 && OPT="wafw00f recon-ng fierce amass subfinder enum4linux-ng sslyze testssl.sh proxychains4 \
      dirsearch feroxbuster wpscan nuclei dalfox commix hashid mdk4 set exploitdb \
      impacket-scripts responder evil-winrm imagemagick" \
 && has_candidate() { apt-cache policy "$1" 2>/dev/null | grep -qE 'Candidate: [^ (]'; } \
 && for p in $OPT; do \
      if has_candidate "$p"; then PKGS="$PKGS $p"; else echo "optional package unavailable in kali-rolling: $p"; fi; \
    done \
 && if has_candidate netexec; then PKGS="$PKGS netexec"; \
    elif has_candidate crackmapexec; then PKGS="$PKGS crackmapexec"; \
    else echo "optional package unavailable in kali-rolling: netexec/crackmapexec"; fi \
 && apt-get install -y --no-install-recommends $PKGS \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb /tmp/*

# Render runs containers with NoNewPrivs=1, and the kernel refuses to exec files that carry
# file capabilities under that flag (nmap's wrapper dies with "Operation not permitted").
# Bounding set has no NET_RAW/NET_ADMIN anyway, so strip every file capability in the image:
# tools then run unprivileged as `nyx` and use connect/userland modes (nmap -sT -sV -Pn).
RUN for d in /usr/bin /usr/sbin /usr/lib /usr/libexec /opt; do \
      if [ -d "$d" ]; then \
        getcap -r "$d" 2>/dev/null | while read -r f rest; do \
          echo "stripping file caps: $f ($rest)"; setcap -r "$f" || true; \
        done; \
      fi; \
    done \
 && ! getcap -r /usr/lib/nmap 2>/dev/null | grep -q .

# Desktop wallpaper: find Kali's shipped wallpaper and bake a fallback (no Kali wallpaper
# on a lean image still leaves a usable dark desktop).
RUN mkdir -p /opt/nyx-kali/wallpaper \
 && WALL="$(ls /usr/share/backgrounds/kali/*.png /usr/share/backgrounds/kali-16x9/* /usr/share/backgrounds/kali/*.jpg 2>/dev/null | head -n 1 || true)" \
 && if [ -n "$WALL" ]; then cp "$WALL" /opt/nyx-kali/wallpaper/default.${WALL##*.}; echo "wallpaper: $WALL"; else echo "no kali wallpaper shipped; solid colour fallback"; fi

COPY gateway /opt/nyx-kali/gateway
COPY start.sh /usr/local/bin/nyx-kali-start
COPY nyx-session /usr/local/bin/nyx-session
RUN chmod 755 /usr/local/bin/nyx-kali-start /usr/local/bin/nyx-session \
 && chmod 644 /opt/nyx-kali/gateway/server.mjs /opt/nyx-kali/gateway/login.html

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD curl -fsS "http://127.0.0.1:${PORT}/api/health" || exit 1

CMD ["/usr/local/bin/nyx-kali-start"]
