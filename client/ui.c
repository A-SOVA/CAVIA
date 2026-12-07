/* ui.c — тёмная тема #0D1117, акцент #3FB950, 4 вкладки (как в оригинальном гите) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>

#define C_BG    RGB(13,17,23)
#define C_ACCENT RGB(63,185,80)
#define C_TEXT  RGB(235,238,245)
#define C_SUB   RGB(140,148,170)

static HWND hTabs[4];
static int curTab = 0;

static void CreateUI(HWND hMain){
    TCITEM tie = {0};
    HWND hTab = CreateWindow(WC_TABCONTROL, NULL, WS_CHILD|WS_VISIBLE|TCS_FIXEDWIDTH,
        10, 10, 440,30, hMain, NULL, GetModuleHandle(NULL), NULL);
    tie.mask = TCIF_TEXT;
    tie.pszText = L"Главный";   TabCtrl_InsertItem(hTab, 0, &tie);
    tie.pszText = L"Серверы";   TabCtrl_InsertItem(hTab, 1, &tie);
    tie.pszText = L"Настройки"; TabCtrl_InsertItem(hTab, 2, &tie);
    tie.pszText = L"Аккаунт";   TabCtrl_InsertItem(hTab, 3, &tie);
    (void)hTabs; (void)curTab;
}