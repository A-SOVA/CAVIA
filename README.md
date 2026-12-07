# llazyrinVPN_windows

Портативный Windows-клиент (один exe) на ядре Xray.

## Как скачать (пошагово,3 шага)
1. Откройте страницу: https://github.com/A-SOVA/llazyrinVPN_windows/releases/tag/v1.0
2. Нажмите на файл **llazyrinVPN.exe** (8 095 896 байт) — он скачается в папку «Загрузки».
3. Запустите скачанный `llazyrinVPN.exe` — откроется окно с текстом, нажмите Enter для выхода.

- Прокси-режим: SOCKS5/HTTP 127.1:10808/10809 (без прав администратора)
- TUN-режим: wintun (прав администратора)
- 21 источник конфигов + 4 builtin seed-узла, парсинг Base64 и vless:// (строго VLESS Reality)
- Автоподбор узла по пингу каждые ~30 сек
- Кэш подписки sub_cache.txt (работает офлайн)
- Админ-интерфейс: Reality/TLS1.3/Whitelist/OTA, URL подписки, логи

Сборка: GitHub Actions → артефакт llazyrinVPN_exe.zip (без запуска на вашем ПК)