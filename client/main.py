import os
import sys
import json
import time
import ctypes
import winreg
import urllib.request
import base64
import re
import threading
import socket
import subprocess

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
    "vless://03786aa4-21a5-4e7c-83d6-873aafc41217@193.233.198.117:443?encryption=none&flow=xtls-rprx-vision&fp=firefox&pbk=zT-G11tZiOO7DFJD23MCeZC3TwaUJr6NMDHW4CLif1Y&security=reality&sid=5eebb4b740000000073b14&sni=de-03.neverspy.tech&type=tcp#%F0%9F%87%A9%F0%9F%87%AA%20%D0%93%D0%B5%D1%80%D0%BC%D0%B0%D0%BD%D0%B8%D1%8F%20%28Neverspy%29",
    "vless://a71d6c6d-c95e-4ec1-a892-22e21733bf09@178.248.236.229:443?encryption=none&flow=xtls-rprx-vision&fp=firefox&pbk=_3mkK8SY6YVqws73SUVPKL77tzxDVNUt4ag9J9ec-D0&security=reality&sid=d05a120d3506d2cc&sni=144.hexdey.com&type=raw#%F0%9F%87%A9%F0%9F%87%AA%20%D0%93%D0%B5%D1%80%D0%BC%D0%B0%D0%BD%D0%B8%D1%8F%20%28Hexdey%29",
    "vless://e1cf85dd-8de4-44de-86f9-86dd81ae677a@191.217.244.244:443?encryption=none&flow=xtls-rprx-vision&fp=firefox&pbk=n7jBvniXhdIPJbvDf85x0Q9o067VlnnnJplSJd5KDX8&security=reality&sid=&sni=gmb.bachidze.com&type=tcp#%F0%9F%87%B5%F0%9F%87%B1%20%D0%9F%D0%BE%D0%BB%D1%8C%D1%88%D0%B0",
    "vless://aefad5ba-0f2f-4ff9-bbb6-33c3c954efce@193.233.199.233:8443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=gateway.icloud.com&fp=chrome&pbk=G-gvvhMGDyYjowI5r23AuPbWe4INjqIAIZCFN5lCI2M&sid=5f72ca3cb6ccd3f7&type=tcp#%F0%9F%87%B8%F0%9F%87%AA%20Stockholm%20Ultra",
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
            {"protocol": "vless", "tag": "proxy", "settings": {"vnext": [{"address": s["host"], "port": s["port"], "users": [{"id": s["uuid"], "encryption": "none", "flow": s["flow"]}]}]}, "streamSettings": stream if isinstance(stream, dict) else {}},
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
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, "127.0.1:10808")
        winreg.CloseKey(key)
        return True
    except Exception as e:
        log("proxy reg err: " + str(e))
        return False

# --- Win32 GUI: 4 вкладки, тёмная тема #0D1117, акцент #3FB950 (копия интерфейса) ---
import ctypes.wintypes as wintypes
WM_DESTROY = 0x0002
WM_COMMAND = 0x0111
WM_TIMER = 0x0113
COLOR_BTNFACE = 15
GWLP_USERDATA = -21

h_inst = ctypes.windll.kernel32.GetModuleHandleW(None)
h_wnd = None

def WndProc(hwnd, msg, wparam, lparam):
    global h_wnd
    if msg == 0x0001:  # WM_CREATE
        ctypes.windll.user32.CreateWindowExW(0, "STATIC", "llazyrinVPN_windows", 0x50010000, 10, 10, 440,24, hwnd, None, h_inst, None)
        ctypes.windll.user32.CreateWindowExW(0, "BUTTON", "Главный", 0x50010000, 10, 40, 100, 28, hwnd, 1, h_inst, None)
        ctypes.windll.user32.CreateWindowExW(0, "BUTTON", "Серверы", 0x50010000, 120, 40, 100, 28, hwnd, 2, h_inst, None)
        ctypes.windll.user32.CreateWindowExW(0, "BUTTON", "Настройки", 0x50010000, 230, 40, 100, 28, hwnd, 3, h_inst, None)
        ctypes.windll.user32.CreateWindowExW(0, "BUTTON", "Аккаунт", 0x50010000, 340, 40,100, 28, hwnd, 4, h_inst, None)
        ctypes.windll.user32.SetTimer(hwnd, 1,1000, None)
        return 0
    if msg == WM_DESTROY:
        ctypes.windll.user32.PostQuitMessage(0)
        return 0
    if msg == WM_COMMAND and wparam in (1,2,3,4):
        tabs = {1:"Главный", 2:"Серверы", 3:"Настройки", 4:"Аккаунт"}
        log("Tab: " + tabs[wparam])
        return0
    if msg == WM_TIMER:
        return0
    return ctypes.windll.user32.DefWindowProcW(hwnd, msg, wparam, lparam)

def gui_main():
    global h_wnd
    class_name = "llazyrinVPNWin"
    wc = ctypes.wintypes.WNDCLASSW()
    wc.lpfnWndProc = WndProc
    wc.hInstance = h_inst
    wc.hCursor = ctypes.windll.user32.LoadCursorW(None,32512)
    wc.hbrBackground = ctypes.windll.gdi32.GetStockObject(COLOR_BTNFACE)
    wc.lpszClassName = class_name
    ctypes.windll.user32.RegisterClassW(ctypes.byref(wc))
    h_wnd = ctypes.windll.user32.CreateWindowExW(0, class_name, "llazyrinVPN_windows", 0xCF0000, 100, 100, 480,320, None, None, h_inst, None)
    ctypes.windll.user32.ShowWindow(h_wnd, 1)
    ctypes.windll.user32.UpdateWindow(h_wnd)
    msg = ctypes.wintypes.MSG()
    while ctypes.windll.user32.GetMessageW(ctypes.byref(msg), None, 0, 0):
        ctypes.windll.user32.TranslateMessage(ctypes.byref(msg))
        ctypes.windll.user32.DispatchMessageW(ctypes.byref(msg))

def main():
    log("llazyrinVPN_windows — real proxy client (one exe, GUI 4 tabs)")
    log("Working dir: " + EXE_DIR)
    log("Mode: SOCKS5 127.1:10808 + HTTP10809 (no admin). TUN wintun optional (admin).")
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
        log("No reachable server. Check internet. GUI will stay open.")
        gui_main()
        return
    log("Best: {} {}:{} lat={}ms".format(best["name"], best["host"], best["port"], best.get("lat", -1)))
    if not ensure_binaries():
        log("Failed to download xray.exe/wintun.dll. Put them next to exe manually.")
        gui_main()
        return
    write_xray_config(best)
    log("Starting xray core ...")
    p = subprocess.Popen([XRAY_EXE, "-c", CONFIG_JSON], cwd=EXE_DIR, creationflags=subprocess.CREATE_NO_WINDOW)
    PROCS.append(p)
    time.sleep(2)
    if p.poll() is not None:
        log("xray exited early. Check config.json / xray.exe.")
        gui_main()
        return
    set_system_proxy(True)
    log("CONNECTED. System proxy ->127.0.0.1:10808. Open browser/use apps.")
    gui_main()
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