/* xray_config.c — генерация конфига Xray (Reality/WS, routing geoip:ru/geosite:category-ru → direct) */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int WriteXrayConfig(const char* host, int port, const char* uuid, const char* pbk, const char* sni, const char* sid, const char* fp, const char* flow, int isReality, const char* cfgPath){
    char stream[640];
    if(isReality){
        snprintf(stream,sizeof stream,
          "\"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"%s\",\"fingerprint\":\"%s\",\"publicKey\":\"%s\",\"shortId\":\"%s\",\"spiderX\":\"/\"}}",
          sni[0]?sni:host, fp[0]?fp:"chrome", pbk, sid[0]?sid:"");
    } else {
        snprintf(stream,sizeof stream,
          "\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"%s\"},\"wsSettings\":{\"path\":\"/\",\"headers\":{\"Host\":\"%s\"}}}",
          sni[0]?sni:host, sni[0]?sni:host);
    }
    char cfg[4096];
    snprintf(cfg,sizeof cfg,
     "{\"log\":{\"loglevel\":\"warning\"},\"dns\":{\"servers\":[\"1.1.1.1\",\"8.8.8.8\"]},"
     "\"inbounds\":[{\"tag\":\"socks\",\"port\":10808,\"protocol\":\"socks\",\"settings\":{\"udp\":true}},{\"tag\":\"http\",\"port\":10809,\"protocol\":\"http\"}],"
     "\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"%s\",\"port\":%d,\"users\":[{\"id\":\"%s\",\"encryption\":\"none\",\"flow\":\"%s\"}]}]},%s},"
     "{\"protocol\":\"freedom\",\"tag\":\"direct\"}],"
     "\"routing\":{\"rules\":[{\"type\":\"field\",\"domain\":[\"geosite:category-ru\",\"full:llazyrin.online\"],\"outboundTag\":\"direct\"},{\"type\":\"field\",\"ip\":[\"90.0.0.0/8\",\"10.0.0/8\",\"172.16.0.0/12\",\"192.168.0.0/16\"],\"outboundTag\":\"direct\"}]}}",
     host, port, uuid, flow[0]?flow:"none", stream);
    FILE* f=fopen(cfgPath,"w"); if(!f) return 0;
    fprintf(f,"%s",cfg); fclose(f);
    return 1;
}