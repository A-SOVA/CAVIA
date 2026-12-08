import os
import sys
import json
import time
import base64
import re
import socket
import threading
import subprocess
import traceback
import urllib.request
import urllib.parse
import zipfile
import ctypes
import ctypes.wintypes as wt

APP = "llazyrinVPN"
VER = "3.1.6"

EXE_DIR = os.path.dirname(os.path.abspath(sys.argv[0]))
BUNDLE_DIR = getattr(sys, "_MEIPASS", EXE_DIR)


def _core(name):
    # файл рядом с exe важнее (его можно заменить), иначе ядро из onefile-бандла
    local = os.path.join(EXE_DIR, name)
    return local if os.path.exists(local) else os.path.join(BUNDLE_DIR, name)


SINGBOX_EXE = _core("sing-box.exe")
WINTUN_DLL = _core("wintun.dll")
XRAY_EXE = _core("xray.exe")
TUN_CFG = os.path.join(EXE_DIR, "tun.json")
PROXY_CFG = os.path.join(EXE_DIR, "proxy.json")
SUB_CACHE = os.path.join(EXE_DIR, "sub_cache.txt")
LOG_FILE = os.path.join(EXE_DIR, "llazyrinVPN.log")

SOURCES = [
    "https://vpn.llazyrin.ru/sub",
    "https://llazyrin.online/api/app/servers?raw=1",
    "https://llazyrin.online/api/app/mobile-configs",
    "https://llazyrin.online/api/app/community/servers/top",
    "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/freefq/free/master/v2",
    "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
    "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub2.txt",
    "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
    "https://raw.githubusercontent.com/d010b/custom_geoip/refs/heads/main/whitelist_url.txt",
    "https://llazyrin.online/cellular_whitelist.txt",
    "https://llazyrin.online/mobile_whitelist_configs.txt",
    "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
    "https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
]

BUILTIN_SEEDS = [
    "vless://03786aa4-21a5-4e7c-83d6-873aafc41217@193.233.198.117:443?encryption=none&flow=xtls-rprx-vision&fp=firefox&pbk=zT-G11tZiOO7DFJD23MCeZC3TwaUJr6NMDHW4CLif1Y&security=reality&sid=5eebb4b74e873b14&sni=de-03.neverspy.tech&type=tcp#Germany-Neverspy",
    "vless://a71d6c6d-c95e-4ec1-a892-22e21733bf09@178.248.236.229:443?encryption=none&flow=xtls-rprx-vision&fp=firefox&pbk=_3mkK8SY6YVqws73SUVPKL77tzxDVNUt4ag9J9ec-D0&security=reality&sid=d05a120d3506d2cc&sni=144.hexdey.com&type=raw#Germany-Hexdey",
    "vless://e1cf85dd-8de4-44de-86f9-86dd81ae677a@191.217.244.244:443?encryption=none&flow=xtls-rprx-vision&fp=firefox&pbk=n7jBvniXhdIPJbvDf85x0Q9o067VlnnnJplSJd5KDX8&security=reality&sid=&sni=gmb.bachidze.com&type=tcp#Poland",
    "vless://aefad5ba-0f2f-4ff9-bbb6-33c3c954efce@193.233.199.233:8443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=gateway.icloud.com&fp=chrome&pbk=G-gvvhMGDyYjowI5r23AuPbWe4INjqIAIZCFN5lCI2M&sid=5f72ca3cb6ccd3f7&type=tcp#Stockholm",
]

SERVERS = {}
SERVERS_ORDER = []
PROCS = []
STATUS = ["Готов", "Нажмите ПОДКЛЮЧИТЬ"]
MODE = ["tun"]
FORCE_PROXY = [False]
PREFER = [""]          # raw последнего удачного узла
JOBS = {}              # имя задачи -> [поток, hwnd-цель]


def bg(fn, hwnd=None):
    t = threading.Thread(target=fn, daemon=True)
    t.start()
    if hwnd:
        JOBS[id(t)] = [t, hwnd]
    return t


def alert(text, title=None):
    # авто-закрытие пакетного окна: показываем там код или в MessageBox, а не молчим
    msg = str(text)[-1500:]
    try:
        log(msg)
    except Exception:
        pass
    try:
        ctypes.windll.user32.MessageBoxW(None, msg, title or (APP + " " + VER), 0x10)
    except Exception:
        pass


def log(msg):
    line = "[%s] %s" % (APP, msg)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception:
        pass
    try:
        if sys.stdout is not None:
            sys.stdout.write(line + "\n")
            sys.stdout.flush()
    except Exception:
        pass


def http_get(url, timeout=12):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "okhttp/4.12.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", "replace")
    except Exception:
        return ""


def b64(data):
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
        rest = line[at + 1:]
        qm = rest.find("?")
        hm = rest.find("#")
        end = qm if qm != -1 else (hm if hm != -1 else len(rest))
        hp = rest[:end]
        c = hp.find(":")
        if c == -1:
            return None
        host = hp[:c]
        port = int(hp[c + 1:end])
        q = ""
        if qm != -1:
            qe = hm if hm != -1 else len(rest)
            q = rest[qm + 1:qe]
        p = dict(x.split("=", 1) for x in q.split("&") if "=" in x)
        pbk = p.get("pbk", "")
        sec = p.get("security", "")
        typ = p.get("type", "tcp")
        is_reality = bool(pbk) and sec == "reality"
        if not is_reality and typ != "ws":
            return None
        name = (rest[hm + 1:] if hm != -1 else host)
        name = urllib.parse.unquote(name).strip() or host
        return {
            "name": name[:30], "host": host, "port": port, "uuid": uuid,
            "pbk": pbk, "sni": p.get("sni", host), "sid": p.get("sid", ""),
            "fp": p.get("fp", "chrome"), "flow": p.get("flow", ""),
            "type": typ, "is_reality": is_reality, "raw": line,
        }
    except Exception:
        return None


MAX_POOL = 120


def seed_pool():
    # официальные узлы всегда доступны, даже без интернета для подписок
    for seed in BUILTIN_SEEDS:
        x = parse_vless(seed)
        if x:
            SERVERS[x["raw"]] = x


def feed(text):
    text = text.strip()
    if not text:
        return
    if not text.startswith("vless://") and len(text) > 64:
        if all(ch.isalnum() or ch in "+/=\r\n" for ch in text[:300]):
            d = b64(text)
            if "vless://" in d:
                text = d
    try:
        for line in re.split(r"[\r\n ]+", text):
            line = line.strip()
            if line.startswith("vless://"):
                s = parse_vless(line)
                if not s or s["raw"] in SERVERS:
                    continue
                # дедуп по хосту:порту — отсекаем дубли из подписок и кэша
                if any(x["host"] == s["host"] and x["port"] == s["port"]
                       for x in SERVERS.values()):
                    continue
                SERVERS[s["raw"]] = s
                if len(SERVERS) >= MAX_POOL:
                    raise StopIteration
    except StopIteration:
        pass


def load_cache():
    try:
        if os.path.exists(SUB_CACHE):
            with open(SUB_CACHE, "r", encoding="utf-8") as f:
                feed(f.read())
    except Exception:
        pass


def save_cache():
    try:
        with open(SUB_CACHE, "w", encoding="utf-8") as f:
            f.write("\n".join(SERVERS.keys()))
    except Exception:
        pass


def fetch_all():
    for url in SOURCES:
        if len(SERVERS) >= MAX_POOL:
            break
        feed(http_get(url))
    if not SERVERS:
        for seed in BUILTIN_SEEDS:
            s = parse_vless(seed)
            if s:
                SERVERS[s["raw"]] = s
    save_cache()


def ping(host, port, t=1.5):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(t)
    t0 = time.time()
    try:
        s.connect((host, port))
        return int((time.time() - t0) * 1000)
    except Exception:
        return -1
    finally:
        s.close()


def ping_all():
    from concurrent.futures import ThreadPoolExecutor
    pool = list(SERVERS.values())
    if len(pool) > 120:
        pool = pool[:120]
    with ThreadPoolExecutor(max_workers=30) as ex:
        lats = list(ex.map(lambda st: ping(st["host"], st["port"], t=1.4), pool))
    for st, l in zip(pool, lats):
        st["lat"] = l
    SERVERS_ORDER[:] = sorted(pool, key=lambda st: (0 if st.get("lat", -1) >= 0 else 1,
                                                    st.get("lat", 99999)))
    return SERVERS_ORDER



def download(url, dest):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": APP + "/" + VER})
        with urllib.request.urlopen(req, timeout=180) as r:
            data = r.read()
        if len(data) > 20000:
            with open(dest, "wb") as f:
                f.write(data)
            return True
    except Exception as e:
        log("download fail %s: %s" % (url, e))
    return False


def extract(zip_path, suffix, out_path):
    try:
        with zipfile.ZipFile(zip_path) as z:
            for name in z.namelist():
                if name.lower().endswith(suffix.lower()):
                    with open(out_path, "wb") as f:
                        f.write(z.read(name))
                    return True
    except Exception as e:
        log("extract fail: %s" % e)
    return False


def ensure_singbox():
    if os.path.exists(SINGBOX_EXE) and os.path.exists(WINTUN_DLL):
        return True
    ok = True
    if not os.path.exists(SINGBOX_EXE):
        url = "https://github.com/SagerNet/sing-box/releases/download/v1.9.7/sing-box-1.9.7-windows-amd64.zip"
        zp = os.path.join(EXE_DIR, "singbox.zip")
        if download(url, zp):
            ok = extract(zp, "sing-box.exe", SINGBOX_EXE) and ok
    if not os.path.exists(WINTUN_DLL):
        url = "https://www.wintun.net/builds/wintun-0.14.1.zip"
        zp = os.path.join(EXE_DIR, "wintun.zip")
        if download(url, zp):
            try:
                with zipfile.ZipFile(zp) as z:
                    for name in z.namelist():
                        if name.lower().endswith("amd64/wintun.dll") or name.lower().endswith("bin/wintun.dll"):
                            with open(WINTUN_DLL, "wb") as f:
                                f.write(z.read(name))
                            break
            except Exception:
                pass
    return os.path.exists(SINGBOX_EXE) and os.path.exists(WINTUN_DLL)


def ensure_xray():
    if os.path.exists(XRAY_EXE):
        return True
    zp = os.path.join(EXE_DIR, "xray.zip")
    if download("https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip", zp):
        return extract(zp, "xray.exe", XRAY_EXE)
    return False


def write_tun_config(s):
    tls = {
        "enabled": True,
        "server_name": s["sni"] or s["host"],
        "utls": {"enabled": True, "fingerprint": s["fp"] or "chrome"},
    }
    if s["is_reality"]:
        tls["reality"] = {"enabled": True, "public_key": s["pbk"], "short_id": s["sid"]}
    out = {
        "type": "vless",
        "tag": "proxy",
        "server": s["host"],
        "server_port": s["port"],
        "uuid": s["uuid"],
        "tls": tls,
    }
    if s["flow"] and s["flow"] != "none":
        out["flow"] = s["flow"]
    if s["type"] == "ws":
        out["transport"] = {"type": "ws", "path": "/", "headers": {"Host": s["sni"] or s["host"]}}
    cfg = {
        "log": {"level": "warn"},
        "dns": {
            "servers": [{"tag": "dns", "address": "1.1.1.1", "detour": "proxy"}],
            "final": "dns",
        },
        "inbounds": [{
            "type": "tun",
            "tag": "tun-in",
            "address": ["172.19.0.1/30"],
            "mtu": 1500,
            "auto_route": True,
            "strict_route": True,
            "stack": "mixed",
        }],
        "outbounds": [out, {"type": "direct", "tag": "direct"}],
        "route": {
            "rules": [{"ip_is_private": True, "outbound": "direct"}],
            "final": "proxy",
            "auto_detect_interface": True,
        },
    }
    with open(TUN_CFG, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False)
    return True


def write_proxy_config(s):
    if s["is_reality"]:
        stream = {
            "network": "tcp",
            "security": "reality",
            "realitySettings": {
                "serverName": s["sni"], "fingerprint": s["fp"] or "chrome",
                "publicKey": s["pbk"], "shortId": s["sid"], "spiderX": "/",
            },
        }
    else:
        stream = {
            "network": "ws", "security": "tls",
            "tlsSettings": {"serverName": s["sni"] or s["host"]},
            "wsSettings": {"path": "/", "headers": {"Host": s["sni"] or s["host"]}},
        }
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks", "port": 10808, "protocol": "socks", "settings": {"udp": True}},
            {"tag": "http", "port": 10809, "protocol": "http"},
        ],
        "outbounds": [
            {
                "protocol": "vless", "tag": "proxy",
                "settings": {"vnext": [{"address": s["host"], "port": s["port"],
                                        "users": [{"id": s["uuid"], "encryption": "none",
                                                   "flow": s["flow"] or "none"}]}]},
                "streamSettings": stream,
            },
            {"protocol": "freedom", "tag": "direct"},
        ],
    }
    with open(PROXY_CFG, "w", encoding="utf-8") as f:
        json.dump(cfg, f)
    return True


def set_proxy(enable):
    try:
        key = __import__("winreg").OpenKey(
            __import__("winreg").HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Internet Settings", 0,
            __import__("winreg").KEY_SET_VALUE)
        __import__("winreg").SetValueEx(key, "ProxyEnable", 0, __import__("winreg").REG_DWORD, 1 if enable else 0)
        if enable:
            __import__("winreg").SetValueEx(key, "ProxyServer", 0, __import__("winreg").REG_SZ, "127.0.0.1:10808")
        __import__("winreg").CloseKey(key)
    except Exception:
        pass


def elevate():
    # перезапускаем свой исполняемый файл с запросом прав администратора (UAC)
    args = " ".join(['"%s"' % os.path.basename(sys.executable)] + sys.argv[1:])
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, args, EXE_DIR, 1)


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def cleanup():
    set_proxy(False)
    while PROCS:
        p = PROCS.pop()
        try:
            p.terminate()
        except Exception:
            pass



def connect_worker():
    try:
        if not SERVERS:
            seed_pool()
            load_cache()
        if not SERVERS:
            STATUS[:] = ["Загрузка подписок...", "21 источник"]
            fetch_all()
        if not SERVERS:
            STATUS[:] = ["Нет узлов", "Проверьте интернет"]
            return
        # быстро: пинг только выбранного узла, потом живых из кэша, не весь пул
        best = None
        if PREFER[0] in SERVERS:
            cand = SERVERS[PREFER[0]]
            cand["lat"] = ping(cand["host"], cand["port"])
            if cand["lat"] >= 0:
                best = cand
        if not best:
            lats = ping_all()
            best = SERVERS_ORDER[0] if (SERVERS_ORDER and
                                        SERVERS_ORDER[0].get("lat", -1) >= 0) else None
        if not best:
            # даже мёртвые фоллбэки не должны вешать — попробуем первый в пуле
            first = list(SERVERS.values())[:1]
            best = first[0] if first else None
        if not best:
            STATUS[:] = ["Узлы недоступны", "Проверьте интернет"]
            return
        PREFER[0] = best["raw"]
        STATUS[:] = ["Выбран: %s" % best["name"], "%s:%d · %d ms" % (best["host"], best["port"], best.get("lat", -1))]
        tun_ok = is_admin() and not FORCE_PROXY[0] and ensure_singbox()
        if tun_ok:
            write_tun_config(best)
            STATUS[:] = ["Запуск TUN...", "sing-box · %s" % best["name"]]
            p = subprocess.Popen([SINGBOX_EXE, "run", "-c", TUN_CFG], cwd=EXE_DIR,
                                 creationflags=subprocess.CREATE_NO_WINDOW)
            PROCS.append(p)
            time.sleep(3)
            if p.poll() is not None:
                # TUN не поднялся — автоматически переходим на прокси
                log("TUN exited rc=%s, fallback to proxy" % p.returncode)
                try:
                    p.terminate()
                except Exception:
                    pass
                PROCS.clear()
                tun_ok = False
                STATUS[:] = ["TUN не поднялся — прокси", "xray · %s" % best["name"]]
            else:
                MODE[0] = "tun"
                time.sleep(1)
        if not tun_ok:
            if not ensure_xray():
                STATUS[:] = ["Нет ядра", "sing-box/xray не скачались"]
                return
            write_proxy_config(best)
            STATUS[:] = ["Запуск прокси...", "xray · %s" % best["name"]]
            p = subprocess.Popen([XRAY_EXE, "-c", PROXY_CFG], cwd=EXE_DIR,
                                 creationflags=subprocess.CREATE_NO_WINDOW)
            PROCS.append(p)
            set_proxy(True)
            MODE[0] = "proxy"
        time.sleep(2)
        if PROCS and PROCS[0].poll() is not None:
            STATUS[:] = ["Не удалось запустить ядро", "См. llazyrinVPN.log"]
            cleanup()
            return
        if MODE[0] == "tun":
            STATUS[:] = ["ПОДКЛЮЧЕНО (TUN)", "%s · весь трафик" % best["name"]]
        else:
            STATUS[:] = ["ПОДКЛЮЧЕНО (прокси)", "%s · 127.0.0.1:10808" % best["name"]]
    except Exception:
        log(traceback.format_exc())
        STATUS[:] = ["Ошибка", "См. llazyrinVPN.log"]


# ---------------- GUI (тёмная тема, 4 вкладки) ----------------

WM_CREATE = 0x0001
WM_DESTROY = 0x0002
WM_CLOSE = 0x0010
WM_COMMAND = 0x0111
WM_TIMER = 0x0113
WM_ERASEBKGND = 0x0014
WM_DRAWITEM = 0x002B
WM_CTLCOLORSTATIC = 0x0138
WM_CTLCOLORLISTBOX = 0x0134

BS_OWNERDRAW = 0x0000000B
WS_CHILD = 0x40000000
WS_VISIBLE = 0x10000000
WS_VSCROLL = 0x00200000
WS_BORDER = 0x00800000
LBS_NOINTEGRALHEIGHT = 0x00000100
LBS_NOTIFY = 0x00000001


def rgb(r, g, b):
    return r | (g << 8) | (b << 16)


C_BG = rgb(13, 17, 23)
C_CARD = rgb(22, 27, 34)
C_CARD2 = rgb(30, 36, 44)
C_ACCENT = rgb(63, 185, 80)
C_RED = rgb(248, 81, 73)
C_TEXT = rgb(233, 239, 245)
C_DIM = rgb(153, 163, 175)
C_LINE = rgb(52, 60, 70)


class RECT(ctypes.Structure):
    _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                ("right", ctypes.c_long), ("bottom", ctypes.c_long)]


class DRAWITEMSTRUCT(ctypes.Structure):
    _fields_ = [("CtlType", ctypes.c_uint), ("CtlID", ctypes.c_uint),
                ("itemID", ctypes.c_uint), ("itemAction", ctypes.c_uint),
                ("itemState", ctypes.c_uint), ("hwndItem", ctypes.c_void_p),
                ("hDC", ctypes.c_void_p), ("rcItem", RECT),
                ("itemData", ctypes.c_size_t)]


LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t)


class WNDCLASSW(ctypes.Structure):
    _fields_ = [("style", ctypes.c_uint), ("lpfnWndProc", ctypes.c_size_t),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                ("hInstance", ctypes.c_void_p), ("hIcon", ctypes.c_void_p),
                ("hCursor", ctypes.c_void_p), ("hbrBackground", ctypes.c_void_p),
                ("lpszMenuName", ctypes.c_wchar_p), ("lpszClassName", ctypes.c_wchar_p)]


class POINT(ctypes.Structure):
    _fields_ = [("x", ctypes.c_long), ("y", ctypes.c_long)]


class MSG(ctypes.Structure):
    _fields_ = [("hwnd", ctypes.c_void_p), ("message", ctypes.c_uint),
                ("wParam", ctypes.c_size_t), ("lParam", ctypes.c_ssize_t),
                ("time", ctypes.c_uint), ("pt", POINT)]


h_inst = None
h_wnd = None
h_title = None
h_status = None
h_hint = None
h_connect = None
h_list = None
h_refresh = None
h_settings = None
h_account = None
h_sel = None
h_tab = [None, None, None, None]
h_brush_bg = None
h_font = None
h_font_big = None
_wndproc = None
TAB = [0]
CTRL_TEXT = {}


def protos():
    u = ctypes.windll.user32
    g = ctypes.windll.gdi32
    k = ctypes.windll.kernel32
    k.GetModuleHandleW.restype = ctypes.c_void_p
    k.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
    u.CreateWindowExW.restype = ctypes.c_void_p
    u.CreateWindowExW.argtypes = [ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_wchar_p,
                                  ctypes.c_uint, ctypes.c_int, ctypes.c_int,
                                  ctypes.c_int, ctypes.c_int, ctypes.c_void_p,
                                  ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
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
    u.SetTimer.restype = ctypes.c_size_t
    u.SetTimer.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint, ctypes.c_void_p]
    u.MessageBoxW.restype = ctypes.c_int
    sh = ctypes.windll.shell32
    sh.ShellExecuteW.restype = ctypes.c_size_t
    sh.ShellExecuteW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
                                 ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_int]
    u.MessageBoxW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
    u.DrawTextW.restype = ctypes.c_int
    u.DrawTextW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint]
    u.SendMessageW.restype = ctypes.c_ssize_t
    u.SendMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_void_p]
    g.CreateSolidBrush.restype = ctypes.c_void_p
    g.CreateSolidBrush.argtypes = [ctypes.c_uint]
    g.DeleteObject.restype = ctypes.c_int
    g.DeleteObject.argtypes = [ctypes.c_void_p]
    g.GetStockObject.restype = ctypes.c_void_p
    g.GetStockObject.argtypes = [ctypes.c_int]
    g.SetTextColor.restype = ctypes.c_uint
    g.SetTextColor.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    g.SetBkMode.restype = ctypes.c_int
    g.SetBkMode.argtypes = [ctypes.c_void_p, ctypes.c_int]
    g.SelectObject.restype = ctypes.c_void_p
    g.SelectObject.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    g.CreateFontW.restype = ctypes.c_void_p
    g.CreateFontW.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                              ctypes.c_int, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint,
                              ctypes.c_uint, ctypes.c_uint, ctypes.c_uint, ctypes.c_uint,
                              ctypes.c_uint, ctypes.c_wchar_p]


def fill(hdc, rc, color):
    br = ctypes.windll.gdi32.CreateSolidBrush(color)
    ctypes.windll.user32.FillRect(ctypes.c_void_p(hdc), ctypes.byref(rc), ctypes.c_void_p(br))
    ctypes.windll.gdi32.DeleteObject(ctypes.c_void_p(br))


def draw_bg(hdc, rc):
    fill(hdc, rc, C_BG)


def paint_button(lp):
    dis = ctypes.cast(lp, ctypes.POINTER(DRAWITEMSTRUCT)).contents
    hdc = dis.hDC
    rc = dis.rcItem
    cid = dis.CtlID
    text = CTRL_TEXT.get(cid, "")
    if cid == 1:
        color = C_RED if STATUS[0].startswith("ПОДКЛЮЧЕНО") else C_ACCENT
        fill(hdc, rc, color)
        tcol = rgb(13, 17, 23)
        font = h_font_big
    elif cid in (10, 11, 12, 13):
        active = (cid - 10) == TAB[0]
        fill(hdc, rc, C_CARD if not active else C_LINE)
        tcol = C_ACCENT if active else C_DIM
        font = h_font
    else:
        pressed = bool(dis.itemState & 0x0020)  # ODS_SELECTED
        fill(hdc, rc, C_CARD2 if pressed else C_CARD)
        tcol = C_TEXT if not pressed else C_ACCENT
        font = h_font
    ctypes.windll.gdi32.SetBkMode(ctypes.c_void_p(hdc), 1)
    ctypes.windll.gdi32.SetTextColor(ctypes.c_void_p(hdc), tcol)
    old = ctypes.windll.gdi32.SelectObject(ctypes.c_void_p(hdc), ctypes.c_void_p(font))
    ctypes.windll.user32.DrawTextW(ctypes.c_void_p(hdc), text, -1, ctypes.byref(rc),
                                   0x00000001 | 0x00000004 | 0x00000020)
    ctypes.windll.gdi32.SelectObject(ctypes.c_void_p(hdc), ctypes.c_void_p(old))
    return 1


LIST_RAW = []


# флаг-эмодзи -> название страны (частые)
FLAG2COUNTRY = {
    "🇩🇪": "Германия", "🇵🇱": "Польша",
    "🇸🇪": "Швеция", "🇺🇸": "США",
    "🇬🇧": "Великобритания", "🇫🇷": "Франция",
    "🇦🇷": "Аргентина", "🇦🇺": "Австралия",
    "🇧🇦": "Бельгия", "🇧🇷": "Бразилия",
    "🇨🇦": "Канада", "🇨🇳": "Китай",
    "🇪🇦": "Испания", "🇪🇸": "Эстония",
    "🇮🇹": "Италия", "🇯🇵": "Япония",
    "🇰🇷": "Корея", "🇱🇹": "Латвия",
    "🇱🇺": "Литва", "🇲🇩": "Чехия",
    "🇳🇱": "Нидерланды", "🇷🇺": "Россия",
    "🇹🇷": "Турция", "🇰🇪": "Грузия",
    "🇸🇰": "Швейцария", "🇨🇭": "Гонконг",
    "🇰🇳": "Казахстан",
}


def flag_of(name):
    name = name or ""
    for i in range(len(name) - 1):
        if 0x1F1E6 <= ord(name[i]) <= 0x1F1FF and 0x1F1E6 <= ord(name[i + 1]) <= 0x1F1FF:
            return name[i:i + 2]
    return ""


COUNTRY_FLAG = {
    "Германия": "🇩🇪", "Польша": "🇵🇱",
    "Швеция": "🇸🇪", "США": "🇺🇸",
    "Великобритания": "🇬🇧", "Франция": "🇫🇷",
    "Турция": "🇹🇷", "Россия": "🇷🇺",
    "Нидерланды": "🇳🇱", "Италия": "🇮🇹",
    "Испания": "🇪🇦", "Казахстан": "🇰🇳",
    "Грузия": "🇰🇪",
}
NAME_COUNTRY = {v: k for k, v in COUNTRY_FLAG.items()}


def country_of(s):
    name = s.get("name", "") or ""
    c = FLAG2COUNTRY.get(flag_of(name))
    if c:
        return c
    # по тексту имени: Germany/Poland/Stockholm/... и кириллица
    text = re.sub(r"[^A-Za-zА-Яа-я]+", " ", name).lower().strip()
    for kw, ctry in (
            ("germany", "Германия"), ("deutsch", "Германия"),
            ("poland", "Польша"), ("polska", "Польша"),
            ("stockholm", "Швеция"), ("sweden", "Швеция"), ("sverige", "Швеция"),
            ("usa", "США"), ("united states", "США"), ("america", "США"),
            ("turkey", "Турция"), ("turk", "Турция"),
            ("russia", "Россия"), ("moscow", "Россия"), ("москва", "Россия"),
            ("netherlands", "Нидерланды"), ("holland", "Нидерланды"),
            ("italy", "Италия"), ("spain", "Испания"), ("kazakh", "Казахстан"),
            ("georgia", "Грузия"), ("uk", "Великобритания"), ("london", "Великобритания"),
            ("france", "Франция"), ("paris", "Франция")):
        if kw in text:
            return ctry
    return ""


JUNK = ("oneclickvpnkeys", "Outline_Vpn", "V2rayng", "v2rayNG",
        "Daily_Configs", "NamiraConfigs", "NarniaConfigs", "Telegram")


def form_name(s):
    name = s.get("name", "") or s["host"]
    flag = flag_of(name)
    clean = re.sub(r"[🌀-🫿☀-➿]+", "", name)
    for j in JUNK:
        clean = clean.replace(j, "")
    clean = re.sub(r"[\W_]+", " ", clean).strip()
    if not clean:
        clean = re.sub(r"@", " ", name).strip() or s["host"]
    label = clean[:24] or "сервер"
    if flag:
        return "%s  %s" % (flag, label)
    ctry = country_of(s)
    fl = COUNTRY_FLAG.get(ctry)
    return ("%s  %s" % (fl, label)) if fl else label


def refresh_list():
    global LIST_RAW
    if not h_list:
        return
    ctypes.windll.user32.SendMessageW(ctypes.c_void_p(h_list), 0x0143, 0, None)  # LB_RESETCONTENT
    LIST_RAW = []
    alive = [s for s in SERVERS.values() if s.get("lat", -1) >= 0]
    # сортировка: свои seed и страны по алфавиту, живые сверху
    alive.sort(key=lambda s: (0 if s.get("raw") in BUILTIN_SEEDS else 1,
                              country_of(s), s.get("lat", 99999)))
    pool = alive or list(SERVERS.values())
    for s in pool[:120]:
        lat = s.get("lat", -1)
        mark = "*" if s["raw"] == PREFER[0] else " "
        ms = ("%d мс" % lat) if lat >= 0 else "-"
        ctry = country_of(s)
        head = "%s %s" % (ctry, form_name(s)) if ctry else form_name(s)
        label = "%s %s | %s:%d | %s" % (mark, head, s["host"], s["port"], ms)
        LIST_RAW.append(s["raw"])
        ctypes.windll.user32.SendMessageW(ctypes.c_void_p(h_list), 0x0180, 0, ctypes.c_wchar_p(label))  # LB_ADDSTRING


def set_tab(i):
    TAB[0] = i
    show_list = (i == 1)
    ctypes.windll.user32.ShowWindow(ctypes.c_void_p(h_list), 5 if show_list else 0)
    ctypes.windll.user32.ShowWindow(ctypes.c_void_p(h_refresh), 5 if show_list else 0)
    if show_list and h_sel:
        ctypes.windll.user32.SetWindowTextW(
            ctypes.c_void_p(h_sel),
            "Клик по серверу — выбрать. Работают: * . Сортировка по стране и пингу.")
    ctypes.windll.user32.ShowWindow(ctypes.c_void_p(h_settings), 5 if i == 2 else 0)
    ctypes.windll.user32.ShowWindow(ctypes.c_void_p(h_account), 5 if i == 3 else 0)
    ctypes.windll.user32.ShowWindow(ctypes.c_void_p(h_hint), 5 if i == 0 else 0)
    if show_list:
        refresh_list()


def WndProc(hwnd, msg, wp, lp):
    global h_status, h_hint, h_connect, h_list, h_refresh, h_settings, h_account, h_sel
    try:
        if msg == WM_CREATE:
            mk = ctypes.windll.user32.CreateWindowExW
            mk(0, "STATIC", APP + "  " + VER, 0x50000000, 20, 12, 580, 26, hwnd, None, h_inst, None)
            for i, (cid, label) in enumerate([(10, "Главный"), (11, "Серверы"),
                                              (12, "Настройки"), (13, "Аккаунт")]):
                CTRL_TEXT[cid] = label
                h_tab[i] = mk(0, "BUTTON", label, WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                              20 + i * 146, 44, 140, 28, hwnd, cid, h_inst, None)
            h_status = mk(0, "STATIC", "", 0x50000000, 20, 80, 580, 26, hwnd, None, h_inst, None)
            h_hint = mk(0, "STATIC", "", 0x50000000, 20, 106, 580, 22, hwnd, None, h_inst, None)
            CTRL_TEXT[1] = "ПОДКЛЮЧИТЬ"
            h_connect = mk(0, "BUTTON", "", WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                           20, 136, 580, 54, hwnd, 1, h_inst, None)
            h_list = mk(0, "LISTBOX", "", WS_CHILD | WS_VSCROLL | WS_BORDER |
                        LBS_NOINTEGRALHEIGHT | LBS_NOTIFY,
                        20, 200, 580, 240, hwnd, 2, h_inst, None)
            CTRL_TEXT[20] = "Обновить список"
            h_refresh = mk(0, "BUTTON", "", WS_CHILD | BS_OWNERDRAW,
                           420, 448, 180, 32, hwnd, 20, h_inst, None)
            h_sel = mk(0, "STATIC", "", 0x50000000, 20, 178, 580, 18, hwnd, None, h_inst, None)
            h_settings = mk(0, "STATIC", "", 0x50000000, 20, 200, 580, 280, hwnd, None, h_inst, None)
            h_account = mk(0, "STATIC", "", 0x50000000, 20, 200, 580, 280, hwnd, None, h_inst, None)
            ctypes.windll.user32.SetWindowTextW(ctypes.c_void_p(h_settings),
                "Режим: автоматически\r\n"
                "· Запуск от администратора -> TUN (весь трафик через туннель, sing-box + wintun)\r\n"
                "· Без прав администратора -> прокси SOCKS5/HTTP 127.0.0.1:10808/10809 (xray)\r\n\r\n"
                "Источники: vpn.llazyrin.ru/sub, llazyrin.online API, GitHub-подписки, встроенные узлы\r\n"
                "Кэш: sub_cache.txt рядом с exe\r\nЛог: llazyrinVPN.log\r\n"
                "Ядра: sing-box.exe и xray.exe упакованы в exe")
            ctypes.windll.user32.SetWindowTextW(ctypes.c_void_p(h_account),
                "Аккаунт не используется.\r\n\r\n"
                "Версия интерфейса соответствует llazyrinVPN " + VER + ".\r\n"
                "Регистрация, промокоды и лимит устройств живут на сервере llazyrin.online\r\n"
                "и в клиенте не реализованы.")
            ctypes.windll.user32.SetTimer(ctypes.c_void_p(hwnd), 1, 700, None)
            set_tab(0)
            return 0
        if msg == WM_COMMAND:
            cid = wp & 0xFFFF
            if cid == 1:
                if STATUS[0].startswith("ПОДКЛЮЧЕНО"):
                    cleanup()
                    STATUS[:] = ["Отключено", "Прокси снят, ядро остановлено"]
                else:
                    threading.Thread(target=connect_worker, daemon=True).start()
                ctypes.windll.user32.InvalidateRect(ctypes.c_void_p(hwnd), None, True)
            elif cid in (10, 11, 12, 13):
                set_tab(cid - 10)
                ctypes.windll.user32.InvalidateRect(ctypes.c_void_p(hwnd), None, True)
            elif cid == 20:
                threading.Thread(target=lambda: (fetch_all(), ping_all(), refresh_list()), daemon=True).start()
            elif cid == 2 and (wp >> 16) == 1:  # LBN_SELCHANGE в списке
                idx = ctypes.windll.user32.SendMessageW(ctypes.c_void_p(h_list), 0x0188, 0, None)  # LB_GETCURSEL
                if 0 <= idx < len(LIST_RAW):
                    raw = LIST_RAW[idx]
                    srv = SERVERS.get(raw)
                    if srv:
                        PREFER[0] = raw
                        STATUS[:] = ["Выбран: %s" % srv["name"], "%s:%d · мес." % (srv["host"], srv["port"])]
                        ctypes.windll.user32.SendMessageW(ctypes.c_void_p(h_list), 0x0187, idx, None)  # LB_SETCURSEL
                        refresh_list()
                        ctypes.windll.user32.InvalidateRect(ctypes.c_void_p(hwnd), None, True)
            return 0
        if msg == WM_DRAWITEM:
            return paint_button(lp)
        if msg == WM_CTLCOLORSTATIC:
            ctypes.windll.gdi32.SetTextColor(ctypes.c_void_p(wp), C_TEXT)
            ctypes.windll.gdi32.SetBkColor(ctypes.c_void_p(wp), C_BG)
            return h_brush_bg
        if msg == WM_CTLCOLORLISTBOX:
            ctypes.windll.gdi32.SetTextColor(ctypes.c_void_p(wp), C_TEXT)
            ctypes.windll.gdi32.SetBkColor(ctypes.c_void_p(wp), C_BG)
            return h_brush_bg
        if msg == WM_ERASEBKGND:
            rc = RECT()
            ctypes.windll.user32.GetClientRect(ctypes.c_void_p(hwnd), ctypes.byref(rc))
            draw_bg(wp, rc)
            return 1
        if msg == WM_TIMER:
            txt = STATUS[0] + ("\r\n" + STATUS[1] if STATUS[1] else "")
            if h_status:
                ctypes.windll.user32.SetWindowTextW(ctypes.c_void_p(h_status), txt)
            return 0
        if msg == WM_CLOSE:
            ctypes.windll.user32.DestroyWindow(ctypes.c_void_p(hwnd))
            return 0
        if msg == WM_DESTROY:
            cleanup()
            ctypes.windll.user32.PostQuitMessage(0)
            return 0
        return ctypes.windll.user32.DefWindowProcW(hwnd, msg, wp, lp)
    except Exception:
        log(traceback.format_exc())
        return ctypes.windll.user32.DefWindowProcW(hwnd, msg, wp, lp)


def gui_main():
    global h_wnd, _wndproc, h_inst, h_brush_bg, h_font, h_font_big
    h_inst = ctypes.windll.kernel32.GetModuleHandleW(None)
    h_brush_bg = ctypes.windll.gdi32.CreateSolidBrush(C_BG)
    h_font = ctypes.windll.gdi32.CreateFontW(-15, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, "Segoe UI")
    h_font_big = ctypes.windll.gdi32.CreateFontW(-19, 0, 0, 0, 700, 0, 0, 0, 0, 0, 0, 0, 0, "Segoe UI")
    name = "llazyrinVPNWnd"
    _wndproc = WNDPROC(WndProc)
    wc = WNDCLASSW()
    wc.lpfnWndProc = ctypes.cast(_wndproc, ctypes.c_void_p).value
    wc.hInstance = ctypes.c_void_p(h_inst)
    wc.hCursor = ctypes.windll.user32.LoadCursorW(None, 32512)
    wc.hbrBackground = ctypes.c_void_p(h_brush_bg)
    wc.lpszClassName = name
    if not ctypes.windll.user32.RegisterClassW(ctypes.byref(wc)):
        log("RegisterClassW err=%d" % ctypes.windll.kernel32.GetLastError())
    h_wnd = ctypes.windll.user32.CreateWindowExW(0, name, APP + " " + VER,
                                                 0x00CF0000, 140, 60, 620, 520,
                                                 None, None, ctypes.c_void_p(h_inst), None)
    if not h_wnd:
        raise RuntimeError("CreateWindowExW failed err=%d" % ctypes.windll.kernel32.GetLastError())
    ctypes.windll.user32.ShowWindow(ctypes.c_void_p(h_wnd), 1)
    ctypes.windll.user32.UpdateWindow(ctypes.c_void_p(h_wnd))
    m = MSG()
    while ctypes.windll.user32.GetMessageW(ctypes.byref(m), None, 0, 0) > 0:
        ctypes.windll.user32.TranslateMessage(ctypes.byref(m))
        ctypes.windll.user32.DispatchMessageW(ctypes.byref(m))


def main():
    log("=== start %s %s admin=%s bundle=%s ===" % (APP, VER, is_admin(), BUNDLE_DIR))
    opt = sys.argv[1:2]
    if opt and opt[0] == "--proxymode":
        MODE[0] = "proxy"
        FORCE_PROXY[0] = True
    if not is_admin() and not FORCE_PROXY[0]:
        elevate()
        os._exit(0)

    protos()
    try:
        gui_main()
    except Exception:
        alert("Окно не создалось.\n\n" + traceback.format_exc())
    finally:
        cleanup()


if __name__ == "__main__":
    main()
