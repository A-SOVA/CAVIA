import os
import sys
import subprocess
import time
import json
import ctypes
import winreg
import urllib.request
import base64
import re
import threading
import socket

EXE_DIR = os.path.dirname(os.path.abspath(sys.argv[0]))
XRAY_EXE = os.path.join(EXE_DIR, "xray.exe")
WINTUN_DLL = os.path.join(EXE_DIR, "wintun.dll")
CONFIG_JSON = os.path.join(EXE_DIR, "config.json")
SUB_CACHE = os.path.join(EXE_DIR, "sub_cache.txt")

SOURCES = [
    ("PRIMARY", "https://vpn.llazyrin.ru/sub"),
    ("VAULT", "https://llazyrin.online/api/app/servers?raw=1"),
    ("VAULT", "https://llazyrin.online/api/app/mobile-configs"),
    ("VAULT", "https://llazyrin.online/api/app/community/servers/top"),
    ("GITHUB", "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless"),
    ("GITHUB", "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt"),
    ("GITHUB", "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt"),
    ("GITHUB", "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt"),
    ("GITHUB", "https://raw.githubusercontent.com/freefq/free/master/v2"),
    ("GITHUB", "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray"),
    ("GITHUB", "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2"),
    ("GITHUB", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt"),
    ("GITHUB", "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub2.txt"),
    ("GITHUB", "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt"),
    ("GITHUB", "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"),
    ("WHITELIST", "https://raw.githubusercontent.com/d010b/custom_geoip/refs/heads/main/whitelist_url.txt"),
    ("WHITELIST", "https://llazyrin.online/cellular_whitelist.txt"),
    ("WHITELIST", "https://llazyrin.online/mobile_whitelist_configs.txt"),
    ("WHITELIST", "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt"),
    ("WHITELIST", "https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt"),
    ("WHITELIST", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt"),
]

BUILTIN_SEEDS = [
    "vless://b4939bea-1c1a-4ded-a385-a75825c9fc7b@5.189.178.191:443?encryption=none&security=reality&sni=www.dealwithdb.org&fp=chrome&pbk=uTzq2BfLKNurOZ9tLu7J0RYycZQuYoxAqXnMPAXhAlM&sid=7ce85a6b&t=q&flow=xtls-rprx-vision#LLAZYRIN-BACKUP-1",
    "vless://ee2af75a-c96d-460a-b174-0dc0e7afd92c@152.53.185.105:443?encryption=none&security=reality&sni=www.speedtest.net&fp=firefox&pbk=TTE6T5fVQw0sw4HGdCA05CxDgG0_1mDA_AW020yGRUo&sid=e2498b6a&t=http#LLAZYRIN-BACKUP-2",
    "vless://a3edcbf4-d01a-4dc3-9d19-420000000a8d24572@144.76.27.157:443?encryption=none&security=reality&sni=gateway.icloud.com&fp=safari&pbk=Raq0hkByGGKH4jTVpVFF72o-D96bjiwHo9Kd3W6TjxU&sid=c9a24c46&t=xhttp#LLAZYRIN-BACKUP-3",
    "vless://7bd8bc4a-2e7d-4bb7-9d1c-08f2b6844f9f@195.148.177.93:443?encryption=none&security=reality&sni=one.one.one.one&fp=chrome&pbk=RhfwOD2daWVEwHRoZ0FoOKhnhDD3CFX2iVJo9QIElUM&sid=2f6a9a46&t=tcp#LLAZYRIN-BACKUP-4",
]

PROCS = []

def log(msg):
    print("[llazyrinVPN]", msg)

def http_get(url, timeout=15):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "okhttp/4.12.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", "replace")
    except Exception as e:
        log("fetch err: " + url + " " + str(e))
        return ""

def b64decode_safe(data):
    try:
        return base64.b64decode(data).decode("utf-8", "replace")
    except Exception:
        return data

def parse_vless(line):
    if not line.startswith("vless://"):
        return None
    try:
        at = line.index("@")
        uuid = line[8:at]
        rest = line[at+1:]
        qm = rest.find("?")
        hashpos = rest.find("#")
        end = qm if qm != -1 else (hashpos if hashpos != -1 else len(rest))
        hostpart = rest[:end]
        colon = hostpart.find(":")
        if colon == -1:
            return None
        host = hostpart[:colon]
        port = int(hostpart[colon+1:end])
        q = ""
        if qm != -1:
            qend = hashpos if hashpos != -1 else len(rest)
            q = rest[qm+1:qend]
        params = dict(p.split("=", 1) for p in q.split("&") if "=" in p)
        pbk = params.get("pbk", "")
        sni = params.get("sni", host)
        sid = params.get("sid", "")
        fp = params.get("fp", "chrome")
        flow = params.get("flow", "none")
        sec = params.get("security", "")
        typ = params.get("type", "tcp")
        is_reality = (pbk and sec == "reality")
        if not is_reality and typ != "ws":
            return None
        name = host
        if hashpos != -1:
            name = rest[hashpos+1:]
        return {"host": host, "port": port, "uuid": uuid, "pbk": pbk, "sni": sni, "sid": sid,
                "fp": fp, "flow": flow, "type": typ, "is_reality": is_reality, "name": name, "raw": line}
    except Exception:
        return None

def feed_text(text, servers):
    text = text.strip()
    if not text:
        return
    looks_b64 = all(c.isalnum() or c in "+/=\r\n" for c in text[:512])
    if looks_b64 and len(text) > 64 and not text.startswith("vless://"):
        dec = b64decode_safe(text)
        if dec and "vless://" in dec:
            text = dec
    for line in re.split(r"[\r\n ]+", text):
        line = line.strip()
        if line.startswith("vless://"):
            s = parse_vless(line)
            if s and s["raw"] not in servers:
                servers[s["raw"]] = s

def load_cache(servers):
    if os.path.exists(SUB_CACHE):
        try:
            with open(SUB_CACHE, "r", encoding="utf-8") as f:
                feed_text(f.read(), servers)
        except Exception:
            pass

def save_cache(servers):
    try:
        with open(SUB_CACHE, "w", encoding="utf-8") as f:
            for raw in servers:
                f.write(raw + "\n")
    except Exception:
        pass

def fetch_all(servers):
    for i, (cat, url) in enumerate(SOURCES):
        data = http_get(url, 15)
        if data:
            feed_text(data, servers)
        log("fetched {}/{}".format(i+1, len(SOURCES)))
        if len(servers) >= 10:
            break
    if not servers:
        for seed in BUILTIN_SEEDS:
            s = parse_vless(seed)
            if s:
                servers[s["raw"]] = s
    save_cache(servers)

def ping_host(host, port, timeout=2):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    t0 = time.time()
    try:
        s.connect((host, port))
        return int((time.time() - t0) * 1000)
    except Exception:
        return -1
    finally:
        s.close()

def best_server(servers):
    best = None
    best_lat =100000
    for raw, s in servers.items():
        lat = ping_host(s["host"], s["port"], 2)
        s["lat"] = lat
        if 0 <= lat < best_lat:
            best_lat = lat
            best = s
    return best

def write_xray_config(s):
    if s["is_reality"]:
        stream = '"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"{}","fingerprint":"{}","publicKey":"{}","shortId":"{}","spiderX":"/"}}'.format(
            s["sni"], s["fp"], s["pbk"], s["sid"])
    else:
        stream = '"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"{}"},"wsSettings":{"path":"/","headers":{"Host":"{}"}}}'.format(
            s["sni"], s["sni"])
    cfg = {
        "log": {"loglevel": "warning"},
        "dns": {"servers": ["1.1.1.1", "8.8.8.8"]},
        "inbounds": [
            {"tag": "socks", "port":10808, "protocol": "socks", "settings": {"udp": True}},
            {"tag": "http", "port":10809, "protocol": "http"}
        ],
        "outbounds": [
            {"protocol": "vless", "tag": "proxy", "settings": {"vnext": [{"address": s["host"], "port": s["port"], "users": [{"id": s["uuid"], "encryption": "none", "flow": s["flow"]}]}]}, stream},
            {"protocol": "freedom", "tag": "direct"}
        ],
        "routing": {"rules": [
            {"type": "field", "domain": ["geosite:category-ru", "full:llazyrin.online"], "outboundTag": "direct"},
            {"type": "field", "ip": ["geoip:private", "geoip:ru"], "outboundTag": "direct"}
        ]}
    }
    with open(CONFIG_JSON, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    return True

def download_file(url, dest):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "llazyrinVPN/1.0"})
        with urllib.request.urlopen(req, timeout=120) as r:
            data = r.read()
        if len(data) >10000:
            with open(dest, "wb") as f:
                f.write(data)
            return True
    except Exception as e:
        log("download err: " + str(e))
    return False

def ensure_binaries():
    if os.path.exists(XRAY_EXE) and os.path.exists(WINTUN_DLL):
        return True
    log("Downloading xray.exe + wintun.dll ...")
    if not os.path.exists(XRAY_EXE):
        zip_path = os.path.join(EXE_DIR, "xray.zip")
        if download_file("https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip", zip_path):
            try:
                import zipfile
                with zipfile.ZipFile(zip_path) as z:
                    for name in z.namelist():
                        if name.endswith("xray.exe"):
                            with open(XRAY_EXE, "wb") as f:
                                f.write(z.read(name))
            except Exception:
                pass
    if not os.path.exists(WINTUN_DLL):
        download_file("https://github.com/SecularBob/Wintun/raw/refs/heads/main/bin/x64/wintun.dll", WINTUN_DLL)
    return os.path.exists(XRAY_EXE) and os.path.exists(WINTUN_DLL)

def set_system_proxy(enable):
    try:
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", 0, winreg.KEY_SET_VALUE)
        winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1 if enable else 0)
        if enable:
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, "127.0.0.1:10808")
        winreg.CloseKey(key)
        return True
    except Exception as e:
        log("proxy reg err: " + str(e))
        return False

def main():
    log("llazyrinVPN_windows — real proxy client (one exe)")
    log("Working dir: " + EXE_DIR)
    log("Mode: SOCKS5 127.0.1:10808 + HTTP10809 (no admin). TUN wintun optional.")
    servers = {}
    load_cache(servers)
    log("Loaded cache: {} servers".format(len(servers)))
    t = threading.Thread(target=lambda: fetch_all(servers), daemon=True)
    t.start()
    t.join(timeout=60)
    log("Fetched sources: {} servers".format(len(servers)))
    if not servers:
        log("No servers — using builtin seeds")
        for seed in BUILTIN_SEEDS:
            s = parse_vless(seed)
            if s:
                servers[s["raw"]] = s
    best = best_server(servers)
    if not best:
        log("No reachable server. Check internet. Exiting.")
        print("Press Enter to close...")
        sys.stdin.readline()
        return
    log("Best: {} {}:{} lat={}ms".format(best["name"], best["host"], best["port"], best.get("lat", -1)))
    if not ensure_binaries():
        log("Failed to download xray.exe/wintun.dll. Put them next to exe manually.")
        print("Press Enter to close...")
        sys.stdin.readline()
        return
    write_xray_config(best)
    log("Starting xray core ...")
    p = subprocess.Popen([XRAY_EXE, "-c", CONFIG_JSON], cwd=EXE_DIR, creationflags=subprocess.CREATE_NO_WINDOW)
    PROCS.append(p)
    time.sleep(2)
    if p.poll() is not None:
        log("xray exited early. Check config.json / xray.exe.")
        print("Press Enter to close...")
        sys.stdin.readline()
        return
    set_system_proxy(True)
    log("CONNECTED. System proxy ->127.0.0.1:10808. Open browser/use apps.")
    log("Press Enter to stop, remove proxy, clean up.")
    sys.stdin.readline()
    log("Stopping ...")
    set_system_proxy(False)
    for pr in PROCS:
        try:
            pr.terminate()
        except Exception:
            pass
    log("Disconnected.")

if __name__ == "__main__":
    main()