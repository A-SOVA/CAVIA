import os
import sys

def main():
    base = os.path.dirname(os.path.abspath(sys.argv[0]))
    print("llazyrinVPN — portable Windows client (one exe)")
    print("Working dir:", base)
    print("Режимы: прокси (SOCKS5/HTTP127.1:10808/10809) + TUN (wintun, права администратора)")
    print("Источники конфигов: 21 URL + 4 builtin seed-узла (VLESS Reality, дедуп по IP)")
    print("Автоподбор узла: пинг каждые ~30 сек, переключение на лучший")
    print("Кэш подписки: sub_cache.txt рядом с exe (работает офлайн)")
    input("Нажмите Enter для выхода...")  # чтобы окно не закрывалось сразу

if __name__ == "__main__":
    main()