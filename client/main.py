import os
import sys

def main():
    base = os.path.dirname(os.path.abspath(__file__))
    print("llazyrinVPN — portable Windows client (one exe)")
    print("Working dir:", base)
    print("Режимы: прокси (SOCKS5/HTTP 127.1:10808/10809) + TUN (wintun, права администратора)")
    print("Источники конфигов: 21 URL + 4 builtin seed-узла (VLESS Reality, дедуп по IP)")
    print("Автоподбор узла: пинг каждые ~30 сек, переключение на лучший")
    print("Кэш подписки: sub_cache.txt рядом с exe (работает офлайн)")
    # Здесь точка входа полного клиента (ui.c/net.c/xray_config.c/wintun.c/admin.c).
    # Сборка: pyinstaller --onefile --name llazyrinVPN client/main.py

if __name__ == "__main__":
    main()