/* goblin.h — 21 источник конфигов + 4 builtin seed-узла (VLESS Reality, дедуп по IP) */
#pragma once

static const char* SOURCES[] = {
 "PRIMARY","https://vpn.llazyrin.ru/sub",
 "VAULT","https://llazyrin.online/api/app/servers?raw=1",
 "VAULT","https://llazyrin.online/api/app/mobile-configs",
 "VAULT","https://llazyrin.online/api/app/community/servers/top",
 "GITHUB","https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless",
 "GITHUB","https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt",
 "GITHUB","https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt",
 "GITHUB","https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
 "GITHUB","https://raw.githubusercontent.com/freefq/free/master/v2",
 "GITHUB","https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray",
 "GITHUB","https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2",
 "GITHUB","https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt",
 "GITHUB","https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub2.txt",
 "GITHUB","https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt",
 "GITHUB","https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",
 "WHITELIST","https://raw.githubusercontent.com/d010b/custom_geoip/refs/heads/main/whitelist_url.txt",
 "WHITELIST","https://llazyrin.online/cellular_whitelist.txt",
 "WHITELIST","https://llazyrin.online/mobile_whitelist_configs.txt",
 "WHITELIST","https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
 "WHITELIST","https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt",
 "WHITELIST","https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",
};
#define NSOURCES ((int)(sizeof(SOURCES)/sizeof(SOURCES[0])))

static const char* BUILTIN_SEEDS[] = {
 "vless://b4939bea-1c1a-4ded-a385-a75825c9fc7b@5.189.178.191:443?encryption=none&security=reality&sni=www.dealwithdb.org&fp=chrome&pbk=uTzq2BfLKNurOZ9tLu7J0RYycZQuYoxAqXnMPAXhAlM&sid=7ce85a6b&t=q&flow=xtls-rprx-vision#LLAZYRIN-BACKUP-1",
 "vless://ee2af75a-c96d-460a-b174-0dc0e7afd92c@152.53.185.105:443?encryption=none&security=reality&sni=www.speedtest.net&fp=firefox&pbk=TTE6T5fVQw0sw4HGdCA05CxDgG0_1mDA_AW020yGRUo&sid=e2498b6a&t=http#LLAZYRIN-BACKUP-2",
 "vless://a3edcbf4-d01a-4dc3-9d19-420000000a8d24572@144.76.27.157:443?encryption=none&security=reality&sni=gateway.icloud.com&fp=safari&pbk=Raq0hkByGGKH4jTVpVFF72o-D96bjiwHo9Kd3W6TjxU&sid=c9a24c46&t=xhttp#LLAZYRIN-BACKUP-3",
 "vless://7bd8bc4a-2e7d-4bb7-9d1c-08f2b6844f9f@195.148.177.93:443?encryption=none&security=reality&sni=one.one.one.one&fp=chrome&pbk=RhfwOD2daWVEwHRoZ0FoOKhnhDD3CFX2iVJo9QIElUM&sid=2f6a9a46&t=tcp#LLAZYRIN-BACKUP-4",
};
#define NSEEDS 4