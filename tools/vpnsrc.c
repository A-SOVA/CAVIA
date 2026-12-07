/*
 * vpnsrc.exe — portable single-file tool (Windows x64)
 * Config sources dumper for llazyrin-freevpn-android
 *
 * Prints every config source found in the repository analysis:
 *   1. Primary subscription endpoint
 *   2. Vault endpoints (llazyrin.online API)
 *   3. Public GitHub subscription URLs
 *   4. Whitelist pool sources
 *   5. Community pool sources
 *   6. Built-in emergency seeds (hardcoded vless:// URIs, verified against repo)
 *   7. Probe / connectivity-check URLs
 *
 * No installer, no runtime deps. --fetch does a live HTTP check (WinINet).
 * Usage:
 *   vpnsrc                 print all sources
 *   vpnsrc --json          print as JSON
 *   vpnsrc --fetch         download each URL and count vless:// links
 */

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#ifdef _WIN32
#include <windows.h>
#include <wininet.h>
#endif

typedef struct { const char* category; const char* name; const char* url; } Source;

static const Source SOURCES[] = {
    /* 1. Primary subscription (VpnSubscriptionClient.java PRIMARY_SUB_URL) */
    {"primary",      "llazyrinVPN main sub",            "https://vpn.llazyrin.ru/sub"},

    /* 2. Vault endpoints (GoblinSecurityVault.java) */
    {"vault",        "servers raw API",                 "https://llazyrin.online/api/app/servers?raw=1"},
    {"vault",        "mobile-configs",                  "https://llazyrin.online/api/app/mobile-configs"},
    {"vault",        "community servers top",           "https://llazyrin.online/api/app/community/servers/top"},

    /* 3. Public GitHub subscriptions (OPEN_SOURCE_SUBSCRIPTION_URLS) */
    {"github-sub",   "yebekhe/TVC vless",               "https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless"},
    {"github-sub",   "barry-far/V2ray-Configs Sub1",    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt"},
    {"github-sub",   "barry-far/V2ray-Configs Sub2",    "https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt"},
    {"github-sub",   "mahdibland/V2RayAggregator",      "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt"},
    {"github-sub",   "freefq/free v2",                  "https://raw.githubusercontent.com/freefq/free/master/v2"},
    {"github-sub",   "mfuu/v2ray",                      "https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray"},
    {"github-sub",   "aiboboxx/v2rayfree",              "https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2"},
    {"github-sub",   "barry-far/V2ray-config Sub1",     "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt"},
    {"github-sub",   "barry-far/V2ray-config Sub2",     "https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub2.txt"},
    {"github-sub",   "Au1rxx free-vpn-subscriptions",   "https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt"},
    {"github-sub",   "Pawdroid/Free-servers",           "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"},

    /* 4. Whitelist pool (WhitelistPoolManager.java) */
    {"whitelist",    "custom_geoip whitelist_url",      "https://raw.githubusercontent.com/d010b/custom_geoip/refs/heads/main/whitelist_url.txt"},
    {"whitelist",    "cellular_whitelist mirror",       "https://llazyrin.online/cellular_whitelist.txt"},
    {"whitelist",    "mobile configs fallback",         "https://llazyrin.online/mobile_whitelist_configs.txt"},
    {"whitelist",    "zieng2/wl vless_universal",       "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt"},
    {"whitelist",    "zieng2/wl vless_lite",            "https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt"},
    {"whitelist",    "igareck VLESS Reality RU mobile", "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt"},

    /* 5. Community share (CommunityPoolManager.java) */
    {"community",    "share endpoint",                  "https://llazyrin.online/api/app/community/servers/share"},

    /* 6. Built-in emergency seeds — verbatim from GoblinSecurityVault.getBuiltinEmergencySeeds() */
    {"seed",         "emergency seed 1 (DE Neverspy)",  "vless://03786aa4-21a5-4e7c-83d6-873aafc41217@193.233.198.117:443?encryption=none&flow=xtls-rprx-vision&fp=firefox&pbk=zT-G11tZiOO7DFJD23MCeZC3TwaUJr6NMDHW4CLif1Y&security=reality&sid=5eebb4b74e873b14&sni=de-03.neverspy.tech&type=tcp#Germany-Neverspy"},
    {"seed",         "emergency seed 2 (DE Hexdey)",    "vless://a71d6c6d-c95e-4ec1-a892-22e21733bf09@178.248.236.229:443?encryption=none&flow=xtls-rprx-vision&fp=firefox&pbk=_3mkK8SY6YVqws73SUVPKL77tzxDVNUt4ag9J9ec-D0&security=reality&sid=d05a120d3506d2cc&sni=144.hexdey.com&type=raw#Germany-Hexdey"},
    {"seed",         "emergency seed 3 (PL Bachidze)",  "vless://e1cf85dd-8de4-44de-86f9-86dd81ae677a@191.217.244.244:443?encryption=none&flow=xtls-rprx-vision&fp=firefox&pbk=n7jBvniXhdIPJbvDf85x0Q9o067VlnnnJplSJd5KDX8&security=reality&sni=gmb.bachidze.com&type=tcp#Poland-Bachidze"},
    {"seed",         "emergency seed 4 (SE Stockholm)", "vless://aefad5ba-0f2f-4ff9-bbb6-33c3c954efce@193.233.199.233:8443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=gateway.icloud.com&fp=chrome&pbk=G-gvvhMGDyYjowI5r23AuPbWe4INjqIAIZCFN5lCI2M&sid=5f72ca3cb6ccd3f7&type=tcp#Stockholm-Ultra"},

    /* 7. Probes (ServerPinger.java) */
    {"probe",        "generate_204 gstatic http",       "http://connectivitycheck.gstatic.com/generate_204"},
    {"probe",        "generate_204 gstatic https",      "https://connectivitycheck.gstatic.com/generate_204"},
    {"probe",        "cloudflare cp",                   "https://cp.cloudflare.com/generate_204"},
    {"probe",        "telegram api",                    "https://api.telegram.org"},
};

static const int N_SOURCES = (int)(sizeof(SOURCES)/sizeof(SOURCES[0]));

static void print_plain(void) {
    const char* cat = "";
    printf("llazyrin-freevpn-android — config sources (%d)\n", N_SOURCES);
    for (int i = 0; i < N_SOURCES; ++i) {
        if (strcmp(cat, SOURCES[i].category) != 0) {
            cat = SOURCES[i].category;
            printf("\n=== [%s] ===\n", cat);
        }
        printf("  %-34s %s\n", SOURCES[i].name, SOURCES[i].url);
    }
}

static void print_json(void) {
    printf("{\n  \"sources\": [\n");
    for (int i = 0; i < N_SOURCES; ++i) {
        printf("    {\"category\":\"%s\",\"name\":\"%s\",\"url\":\"%s\"}%s\n",
               SOURCES[i].category, SOURCES[i].name, SOURCES[i].url,
               (i + 1 < N_SOURCES) ? "," : "");
    }
    printf("  ]\n}\n");
}

#ifdef _WIN32
static void fetch_one(const Source* s) {
    HINTERNET hSess = InternetOpenA("vpnsrc/1.0", INTERNET_OPEN_TYPE_PRECONFIG, NULL, NULL, 0);
    if (!hSess) { printf("  [ERR] InternetOpen\n"); return; }
    HINTERNET hUrl = InternetOpenUrlA(hSess, s->url, NULL, 0,
                                      INTERNET_FLAG_RELOAD | INTERNET_FLAG_SECURE, 0);
    if (!hUrl) {
        printf("  [FAIL] %-36s (err=%lu)\n", s->name, GetLastError());
        InternetCloseHandle(hSess); return;
    }
    char buf[8192]; DWORD got; size_t total = 0; long n_vless = 0;
    while (InternetReadFile(hUrl, buf, sizeof(buf), &got) && got > 0) {
        total += got;
        for (DWORD j = 0; j + 7 < (DWORD)sizeof(buf) && j < got; ++j)
            if (memcmp(buf + j, "vless://", 8) == 0) ++n_vless;
    }
    printf("  [OK]   %-36s bytes=%zu vless~=%ld\n", s->name, total, n_vless);
    InternetCloseHandle(hUrl); InternetCloseHandle(hSess);
}

static void do_fetch(void) {
    printf("\nLive-fetching sources...\n");
    for (int i = 0; i < N_SOURCES; ++i)
        if (strncmp(SOURCES[i].url, "http", 4) == 0) fetch_one(&SOURCES[i]);
}
#endif

int main(int argc, char** argv) {
    int json = 0, fetch = 0;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--json")) json = 1;
        else if (!strcmp(argv[i], "--fetch")) fetch = 1;
        else if (!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
            printf("vpnsrc — llazyrin-freevpn-android config source dumper\n"
                   "usage: vpnsrc [--json] [--fetch]\n");
            return 0;
        }
    }
    if (json) print_json(); else print_plain();
#ifdef _WIN32
    if (fetch) do_fetch();
#else
    (void)fetch;
#endif
    return 0;
}
