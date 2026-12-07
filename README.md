# llazyrinVPN_windows

Портативный Windows-клиент (один exe) на ядре Xray.
- Прокси-режим: SOCKS5/HTTP 127.1:10808/10809 (без прав администратора)
- TUN-режим: wintun (прав администратора)
- 21 источник конфигов + 4 builtin seed-узла, парсинг Base64 и vless:// (строго VLESS Reality)
- Автоподбор узла по пингу каждые ~30 сек
- Кэш подписки sub_cache.txt (работает офлайн)
- Админ-интерфейс: Reality/TLS1.3/Whitelist/OTA, URL подписки, логи

Сборка: GitHub Actions → артефакт llazyrinVPN_exe.zip