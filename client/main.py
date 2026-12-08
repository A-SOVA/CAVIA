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
    line = "[llazyrinVPN] " + str(msg) + "\n"
    try:
        with open(os.path.join(EXE_DIR, "llazyrinVPN.log"), "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass
    try:
        if sys.stdout is not None:
            sys.stdout.write(line)
            sys.stdout.flush()
    except Exception:
        pass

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
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, "127.0.0.1:10808")
        winreg.CloseKey(key)
        return True
    except Exception as e:
        log("proxy reg err: " + str(e))
        return False

# --- Win32 GUI: окно + вкладки, статус, автоотключение при закрытии ---
import ctypes.wintypes as wintypes
import traceback

class WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", ctypes.c_uint),
        ("lpfnWndProc", ctypes.c_size_t),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", ctypes.c_void_p),
        ("hIcon", ctypes.c_void_p),
        ("hCursor", ctypes.c_void_p),
        ("hbrBackground", ctypes.c_void_p),
        ("lpszMenuName", ctypes.c_wchar_p),
        ("lpszClassName", ctypes.c_wchar_p),
    ]


class POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


class MSG(ctypes.Structure):
    _fields_ = [
        ("hwnd", ctypes.c_void_p),
        ("message", ctypes.c_uint),
        ("wParam", ctypes.c_size_t),
        ("lParam", ctypes.c_ssize_t),
        ("time", ctypes.c_uint),
        ("pt", POINT),
    ]

WM_CREATE = 0x0001
WM_DESTROY = 0x0002
WM_COMMAND = 0x0111
WM_TIMER = 0x0113
COLOR_BTNFACE = 15
LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
PROXY = "127.0.0.1:10808"

def _setup_protos():
    u = ctypes.windll.user32
    g = ctypes.windll.gdi32
    k = ctypes.windll.kernel32

    k.GetModuleHandleW.restype = ctypes.c_void_p
    k.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]

    u.CreateWindowExW.restype = ctypes.c_void_p
    u.CreateWindowExW.argtypes = [ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_wchar_p,
                                  ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                  ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_void_p, ctypes.c_void_p]

    u.DefWindowProcW.restype = ctypes.c_ssize_t
    u.DefWindowProcW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]

    u.GetMessageW.restype = ctypes.c_int
    u.GetMessageW.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint]

    u.TranslateMessage.restype = ctypes.c_int
    u.TranslateMessage.argtypes = [ctypes.c_void_p]
    u.DispatchMessageW.restype = ctypes.c_ssize_t
    u.DispatchMessageW.argtypes = [ctypes.c_void_p]

    u.SetWindowTextW.restype = ctypes.c_int
    u.SetWindowTextW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p]

    u.ShowWindow.restype = ctypes.c_int
    u.ShowWindow.argtypes = [ctypes.c_void_p, ctypes.c_int]
    u.UpdateWindow.restype = ctypes.c_int
    u.UpdateWindow.argtypes = [ctypes.c_void_p]

    u.RegisterClassW.restype = ctypes.c_uint
    u.RegisterClassW.argtypes = [ctypes.c_void_p]

    u.LoadCursorW.restype = ctypes.c_void_p
    u.LoadCursorW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]

    u.PostQuitMessage.restype = None
    u.PostQuitMessage.argtypes = [ctypes.c_int]

    g.GetStockObject.restype = ctypes.c_void_p
    g.GetStockObject.argtypes = [ctypes.c_int]

    u.MessageBoxW.restype = ctypes.c_int
    u.MessageBoxW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]


_setup_protos()

SERVERS = {}
STATUS = "Готов. Нажмите Подключить."
h_inst = None
h_wnd = None
h_status = None
_wndproc = None


def set_status(text):
    global STATUS
    STATUS = text
    log(text)
    try:
        if h_status:
            ctypes.windll.user32.SetWindowTextW(h_status, text)
    except Exception:
        pass


def cleanup():
    try:
        set_system_proxy(False)
    except Exception:
        pass
    while PROCS:
        pr = PROCS.pop()
        try:
            pr.terminate()
        except Exception:
            pass


def connect_worker():
    try:
        if not SERVERS:
            set_status("Загрузка подписки...")
            load_cache(SERVERS)
            fetch_all(SERVERS)
        if not SERVERS:
            set_status("Источники пусты - встроенные узлы")
            for seed in BUILTIN_SEEDS:
                s = parse_vless(seed)
                if s:
                    SERVERS[s["raw"]] = s
        set_status("Узлов: {} - пингую...".format(len(SERVERS)))
        best = best_server(SERVERS)
        if not best:
            set_status("Нет доступных узлов")
            return
        set_status("Выбран: {} ({} ms)".format(best["name"], best.get("lat", -1)))
        if not ensure_binaries():
            set_status("Не удалось скачать xray.exe / wintun.dll")
            return
        write_xray_config(best)
        set_status("Запуск ядра xray...")
        p = subprocess.Popen([XRAY_EXE, "-c", CONFIG_JSON], cwd=EXE_DIR,
                             creationflags=subprocess.CREATE_NO_WINDOW)
        PROCS.append(p)
        time.sleep(2)
        if p.poll() is not None:
            set_status("xray не запустился - см. llazyrinVPN.log")
            return
        set_system_proxy(True)
        set_status("ПОДКЛЮЧЕНО - {} - прокси {}".format(best["name"], PROXY))
    except Exception:
        log(traceback.format_exc())
        set_status("Ошибка - см. llazyrinVPN.log")


def WndProc(hwnd, msg, wparam, lparam):
    global h_status
    try:
        if msg == WM_CREATE:
            ctypes.windll.user32.CreateWindowExW(0, "STATIC", "llazyrinVPN (порт v3.1.6)",
                0x50000000, 14, 10, 430, 22, hwnd, None, h_inst, None)
            h_status = ctypes.windll.user32.CreateWindowExW(0, "STATIC", STATUS,
                0x50000000, 14, 36, 430, 44, hwnd, None, h_inst, None)
            ctypes.windll.user32.CreateWindowExW(0, "BUTTON", "Подключить", 0x50010000,
                14, 90, 130, 32, hwnd, 1, h_inst, None)
            ctypes.windll.user32.CreateWindowExW(0, "BUTTON", "Серверы", 0x50010000,
                152, 90, 130, 32, hwnd, 2, h_inst, None)
            ctypes.windll.user32.CreateWindowExW(0, "BUTTON", "Настройки", 0x50010000,
                290, 90, 130, 32, hwnd, 3, h_inst, None)
            ctypes.windll.user32.SetTimer(hwnd, 1, 1000, None)
            return 0
        if msg == WM_DESTROY:
            set_status("Отключение...")
            cleanup()
            ctypes.windll.user32.PostQuitMessage(0)
            return 0
        if msg == WM_COMMAND:
            if wparam == 1:
                threading.Thread(target=connect_worker, daemon=True).start()
            elif wparam == 2:
                set_status("Узлов в пуле: {}".format(len(SERVERS)))
            elif wparam == 3:
                set_status("Прокси {} - кэш sub_cache.txt - лог llazyrinVPN.log".format(PROXY))
            return 0
        if msg == WM_TIMER:
            return 0
        return ctypes.windll.user32.DefWindowProcW(hwnd, msg, wparam, lparam)
    except Exception:
        log(traceback.format_exc())
        return ctypes.windll.user32.DefWindowProcW(hwnd, msg, wparam, lparam)


def gui_main():
    global h_wnd, _wndproc, h_inst
    h_inst = ctypes.windll.kernel32.GetModuleHandleW(None)
    class_name = "llazyrinVPNWin"
    _wndproc = WNDPROC(WndProc)
    wc = WNDCLASSW()
    wc.lpfnWndProc = ctypes.cast(_wndproc, ctypes.c_void_p).value
    wc.hInstance = ctypes.c_void_p(h_inst)
    wc.hCursor = ctypes.windll.user32.LoadCursorW(None, 32512)
    wc.hbrBackground = ctypes.c_void_p(ctypes.windll.gdi32.GetStockObject(COLOR_BTNFACE))
    wc.lpszClassName = class_name
    if not ctypes.windll.user32.RegisterClassW(ctypes.byref(wc)):
        log("RegisterClassW err={}".format(ctypes.windll.kernel32.GetLastError()))
    h_wnd = ctypes.windll.user32.CreateWindowExW(0, class_name, "llazyrinVPN 3.1.6",
        0x00CF0000, 140, 90, 480, 180, None, None, ctypes.c_void_p(h_inst), None)
    if not h_wnd:
        raise RuntimeError("CreateWindowExW failed err={}".format(ctypes.windll.kernel32.GetLastError()))
    ctypes.windll.user32.ShowWindow(ctypes.c_void_p(h_wnd), 1)
    ctypes.windll.user32.UpdateWindow(ctypes.c_void_p(h_wnd))
    msg = MSG()
    while ctypes.windll.user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        ctypes.windll.user32.TranslateMessage(ctypes.byref(msg))
        ctypes.windll.user32.DispatchMessageW(ctypes.byref(msg))


def main():
    log("=== start ===")
    try:
        gui_main()
    except Exception:
        tb = traceback.format_exc()
        log(tb)
        try:
            ctypes.windll.user32.MessageBoxW(None, tb[-1200:], "llazyrinVPN - ошибка", 0x10)
        except Exception:
            pass
    finally:
        cleanup()


if __name__ == "__main__":
    main()
