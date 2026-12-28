# nyx-kali

Real Kali Linux (kali-rolling) desktop on Render: LXDE over TigerVNC + noVNC, wrapped by one Node gateway that also exposes a token-gated exec API for NYX.

## What is in the image

- **Desktop:** Kali rolling, LXDE (openbox + lxpanel + pcmanfm), Kali wallpapers and tool menu, xterm, Firefox ESR
- **Remote screen:** TigerVNC `Xvnc :1` bound to `127.0.0.1:5901` with `SecurityTypes None` (loopback only), noVNC + websockify on `127.0.0.1:6080`
- **Offensive toolset (curated):** nmap, masscan, metasploit-framework, exploitdb/searchsploit, sqlmap, hydra, john, hashcat, medusa, crunch, cewl, wordlists, aircrack-ng, bettercap, hcxdumptool/hcxtools, reaver/bully/pixiewps, gobuster, dirb, ffuf, wfuzz, feroxbuster, dirsearch, nikto, wpscan, nuclei, dalfox, commix, whatweb, wafw00f, dnsrecon, dnsenum, fierce, amass, subfinder, theharvester, recon-ng, smbclient, enum4linux(-ng), ldap-utils, onesixtyone, snmp, nbtscan, macchanger, sslscan, sslyze, testssl.sh, proxychains4, sudo/set, impacket-scripts, responder, netexec, evil-winrm, kerbrute, mitmproxy, radare2, gdb, pwntools, binwalk, foremost, exiftool, steghide, sleuthkit, chntpw, volatility3, testdisk, apktool, patchelf, tshark, tcpdump, arp-scan. Optional packages are installed only if kali-rolling carries them at build time.

## Gateway

| Route | Auth | Purpose |
|---|---|---|
| `GET /api/health` | open | Render health check (`ok`, `x11_socket`, `uptime_s`) |
| `GET /login`, `POST /api/login` | creds | HTML login, sets signed `HttpOnly` session cookie |
| `GET /vnc.html...`, `/websockify` (WS) | session cookie or Basic auth | noVNC desktop stream |
| `POST /api/exec` | `X-Kali-Token` or `Authorization: Bearer` | runs `bash -lc <command>` as the desktop user, `{command, cwd?, timeout_ms?}`, JSON output |
| `GET /api/status` | token | uptime, load, memory, desktop state, installed tool list, top processes |
| `GET|POST /api/screenshot` | token | PNG of `:1` as base64 |

## Env

| Var | Default | Notes |
|---|---|---|
| `PORT` | `8080` (Render sets `10000`) | public listener |
| `KALI_USER` | `nyx` | desktop + exec user, passwordless sudo |
| `KALI_PASSWORD` | random per boot | GUI/basic-auth password |
| `KALI_TOKEN` | random per boot | API token shared with nyx-api |
| `KALI_GEOMETRY` | `1280x800` | VNC framebuffer |
| `KALI_DEPTH` | `24` | VNC colour depth |

## Run locally

```bash
docker build -t nyx-kali .
docker run --rm -p 8080:8080 -p 5901:5901 \
  -e KALI_USER=nyx -e KALI_PASSWORD=nyx -e KALI_TOKEN=devtoken nyx-kali
# GUI: http://localhost:8080/login  ·  API: curl -H "X-Kali-Token: devtoken" http://localhost:8080/api/status
```

## Render notes

Runs as an image web service from `ghcr.io/codekingibk/nyx-kali:latest`. Free instances have 512 MB RAM and 0.1 CPU and sleep after 15 minutes without traffic — the desktop wakes in roughly 30–60 s, and heavy browsers inside the box (Firefox ESR) are liable to OOM. The GitHub workflow makes the GHCR package public and triggers a Render deploy after each push to `main`.
