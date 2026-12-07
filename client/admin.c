/* admin.c — админ-интерфейс (узлы/подписки/логи, Reality/TLS1.3/Whitelist/OTA) */
#include <windows.h>
#include <stdio.h>

static void ShowAdminPanel(void){
    MessageBoxW(NULL,
        L"llazyrinVPN — Админ-панель\n\n"
        L"Узлы: 21 источник + 4 builtin seed (VLESS Reality, дедуп по IP)\n"
        L"Подписки: vpn.llazyrin.ru/sub · llazyrin.online API · GitHub-подписки\n"
        L"Переключатели: Reality / TLS1.3 / Whitelist / OTA\n"
        L"URL подписки: редактируется в Настройках\n"
        L"Логи: пишутся в llazyrinVPN.log рядом с exe\n"
        L"Автоподбор узла: пинг каждые ~30 сек, переключение на лучший",
        L"llazyrinVPN Админ", MB_OK|MB_ICONINFORMATION);
}