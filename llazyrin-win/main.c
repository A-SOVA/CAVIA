/* llazyrinVPN для Windows — портативный клиент (один exe)
 * Дизайн, логика и источники конфигов повторяют Android-приложение
 * yukeme/llazyrin-freevpn-android v3.0.0 (build 81).
 * Туннель: xray.exe + wintun.dll (скачиваются при первом запуске рядом с exe). */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winhttp.h>
#include <ole2.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <time.h>

#define APP_VER   "3.0.0"
#define WNDW 460
#define WNDH 720

/* ---------- палитра ---------- */
static COLORREF C_BG=RGB(16,18,27),C_CARD=RGB(28,31,46),C_CARD2=RGB(36,40,58);
static COLORREF C_ACCENT=RGB(0,200,150),C_TEXT=RGB(235,238,245),C_SUB=RGB(140,148,170);
static COLORREF C_RED=RGB(235,90,90),C_ORANGE=RGB(240,170,60),C_LINE=RGB(50,55,78);

/* ---------- источники конфигов (из исходников APK) ---------- */
typedef struct { const char* cat; const char* url; } SrcInfo;
static const SrcInfo SOURCES[] = {
 {"PRIMARY","https://vpn.llazyrin.ru/sub"},
 {"VAULT","https://llazyrin.online/api/app/servers?raw=1"},
 {"VAULT","https://llazyrin.online/api/app/mobile-configs"},
 {"VAULT","https://llazyrin.online/api/app/community/servers/top"},
 {"GITHUB","https://raw.githubusercontent.com/yebekhe/TVC/main/subscriptions/xray/normal/vless"},
 {"GITHUB","https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub1.txt"},
 {"GITHUB","https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/Sub2.txt"},
 {"GITHUB","https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt"},
 {"GITHUB","https://raw.githubusercontent.com/freefq/free/master/v2"},
 {"GITHUB","https://raw.githubusercontent.com/mfuu/v2ray/master/v2ray"},
 {"GITHUB","https://raw.githubusercontent.com/aiboboxx/v2rayfree/main/v2"},
 {"GITHUB","https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub1.txt"},
 {"GITHUB","https://raw.githubusercontent.com/barry-far/V2ray-config/main/Sub2.txt"},
 {"GITHUB","https://raw.githubusercontent.com/Au1rxx/free-vpn-subscriptions/main/output/v2ray-base64.txt"},
 {"GITHUB","https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"},
 {"WHITELIST","https://raw.githubusercontent.com/d010b/custom_geoip/refs/heads/main/whitelist_url.txt"},
 {"WHITELIST","https://llazyrin.online/cellular_whitelist.txt"},
 {"WHITELIST","https://llazyrin.online/mobile_whitelist_configs.txt"},
 {"WHITELIST","https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt"},
 {"WHITELIST","https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt"},
 {"WHITELIST","https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt"},
};
#define NSOURCES ((int)(sizeof(SOURCES)/sizeof(SOURCES[0])))

/* встроенные emergency-сиды из GoblinSecurityVault.getBuiltinEmergencySeeds() */
static const char* BUILTIN_SEEDS[] = {
 "vless://b4939bea-1c1a-4ded-a385-a75825c9fc7b@5.189.178.191:443?encryption=none&security=reality&sni=www.dealwithdb.org&fp=chrome&pbk=uTzq2BfLKNurOZ9tLu7J0RYycZQuYoxAqXnMPAXhAlM&sid=7ce85a6b&t=q&flow=xtls-rprx-vision#LLAZYRIN-BACKUP-1",
 "vless://ee2af75a-c96d-460a-b174-0dc0e7afd92c@152.53.185.105:443?encryption=none&security=reality&sni=www.speedtest.net&fp=firefox&pbk=TTE6T5fVQw0sw4HGdCA05CxDgG0_1mDA_AW020yGRUo&sid=e2498b6a&t=http#LLAZYRIN-BACKUP-2",
 "vless://a3edcbf4-d01a-4dc3-9d19-42e7a8d24572@144.76.27.157:443?encryption=none&security=reality&sni=gateway.icloud.com&fp=safari&pbk=Raq0hkByGGKH4jTVpVFF72o-D96bjiwHo9Kd3W6TjxU&sid=c9a24c46&t=xhttp#LLAZYRIN-BACKUP-3",
 "vless://7bd8bc4a-2e7d-4bb7-9d1c-08f2b6844f9f@195.148.177.93:443?encryption=none&security=reality&sni=one.one.one.one&fp=chrome&pbk=RhfwOD2daWVEwHRoZ0FoOKhnhDD3CFX2iVJo9QIElUM&sid=2f6a9a46&t=tcp#LLAZYRIN-BACKUP-4",
};
#define NSEEDS 4

/* ---------- модель сервера ---------- */
typedef struct {
    wchar_t name[96]; wchar_t host[128]; int port; wchar_t uuid[64];
    wchar_t pbk[96], sni[96], sid[32], flow[48], fp[24], type[16], key[32];
    int isReality, isWS, latency;
    char raw[900];
} Server;
static Server servers[512];
static int nServers=0, selIdx=-1, topIdx=0;

/* ---------- состояние ---------- */
enum ST { ST_IDLE, ST_LOADING, ST_READY, ST_CONNECTING, ST_CONNECTED, ST_ERROR };
static volatile int state=ST_IDLE;
static wchar_t statusLine[160]=L"Нажмите ПОДКЛЮЧИТЬ";
static wchar_t subNote[160]=L"";
static volatile int progressPct=0;
static wchar_t g_exedir[MAX_PATH]=L"";
static wchar_t g_wintunPath[MAX_PATH]=L"", g_xrayPath[MAX_PATH]=L"", g_cfgPath[MAX_PATH]=L"";
static PROCESS_INFORMATION g_pi; static BOOL g_running=FALSE;
static time_t g_connSince=0;
static CRITICAL_SECTION g_lock;
static HWND hMain;
static HFONT fBig,fMed,fSmall,fTiny;

static void U2W(const char*s,wchar_t*d,int n){ MultiByteToWideChar(CP_UTF8,0,s,-1,d,n); }
static void SetStatus(const wchar_t*s){ wcsncpy(statusLine,s,159); if(hMain) InvalidateRect(hMain,NULL,FALSE); }

/* ---------- HTTP (WinHTTP) ---------- */
static int HttpGetUrl(const char*url,int timeoutMs,char**out,size_t*outLen){
    wchar_t wurl[1024],hostW[256],pathW[900]; URL_COMPONENTS uc;
    int ok=0; HINTERNET hs=NULL,hc=NULL,hr=NULL; char*buf=NULL; size_t cap=65536,len=0;
    U2W(url,wurl,1024);
    memset(&uc,0,sizeof uc); uc.dwStructSize=sizeof uc;
    uc.lpszHostName=hostW; uc.dwHostNameLength=255;
    uc.lpszUrlPath=pathW;  uc.dwUrlPathLength=899;
    hostW[0]=0; pathW[0]=0;
    if(!WinHttpCrackUrl(wurl,0,0,&uc)) return 0;
    if(!hostW[0]) return 0;
    if(!pathW[0]) wcscpy(pathW,L"/");
    BOOL secure=(uc.nScheme==INTERNET_SCHEME_HTTPS);
    hs=WinHttpOpen(L"okhttp/4.12.0",WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!hs) return 0;
    WinHttpSetTimeouts(hs,timeoutMs,timeoutMs,timeoutMs,timeoutMs);
    hc=WinHttpConnect(hs,uc.lpszHostName,(INTERNET_PORT)uc.nPort,0);
    if(!hc) goto done;
    hr=WinHttpOpenRequest(hc,L"GET",uc.lpszUrlPath,NULL,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,secure?WINHTTP_FLAG_SECURE:0);
    if(!hr) goto done;
    if(!WinHttpSendRequest(hr,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)) goto done;
    if(!WinHttpReceiveResponse(hr,NULL)) goto done;
    buf=(char*)malloc(cap); if(!buf) goto done;
    for(;;){ DWORD avail=0,got=0;
        if(!WinHttpQueryDataAvailable(hr,&avail)||!avail) break;
        if(len+avail+1>cap){ size_t nc=(len+avail+1)*2; char*nb=(char*)realloc(buf,nc); if(!nb)break; buf=nb; cap=nc; }
        if(!WinHttpReadData(hr,buf+len,avail,&got)) break; len+=got; }
    buf[len]=0; *out=buf; *outLen=len; ok=1; buf=NULL;
done:
    if(hr)WinHttpCloseHandle(hr); if(hc)WinHttpCloseHandle(hc); if(hs)WinHttpCloseHandle(hs);
    if(buf)free(buf);
    return ok;
}

/* ---------- парсинг vless:// ---------- */
static int QueryParam(const char*q,const char*k,char*out,int n){
    const char*p=q; size_t kl=strlen(k);
    while((p=strstr(p,k))){ if((p==q||p[-1]=='&')&&p[kl]=='='){ p+=kl+1; int i=0;
            while(*p&&*p!='&'&&i<n-1) out[i++]=*p++; out[i]=0; return i>0; } p++; }
    return 0;
}
static void PctDecode(const char*in,char*out,int n){
    int o=0;
    for(int i=0;in[i]&&o<n-1;i++){
        if(in[i]=='%'&&isxdigit((unsigned char)in[i+1])&&isxdigit((unsigned char)in[i+2])){
            char hx[3]={in[i+1],in[i+2],0}; out[o++]=(char)strtol(hx,NULL,16); i+=2;
        } else if(in[i]=='+') out[o++]=' '; else out[o++]=in[i];
    }
    out[o]=0;
}
static int ParseVless(const char*uri,Server*sv){
    memset(sv,0,sizeof *sv);
    if(strncmp(uri,"vless://",8)) return 0;
    const char*at=strchr(uri+8,'@'); if(!at) return 0;
    size_t ul=(size_t)(at-(uri+8)); if(ul>=sizeof sv->uuid||ul<32) return 0;
    memcpy(sv->uuid,uri+8,ul); sv->uuid[ul]=0;
    const char*sp=at+1,*qm=strchr(sp,'?'),*hm=strchr(sp,'#');
    const char*end=qm?qm:(hm?hm:sp+strlen(sp));
    const char*sc=sp; while(sc<end&&*sc&&*sc!=':') sc++;
    if(sc==end||*sc!=':') return 0;
    size_t hl=(size_t)(sc-sp); if(hl==0||hl>=sizeof sv->host) return 0;
    memcpy(sv->host,sp,hl); sv->host[hl]=0;
    sv->port=atoi(sc+1); if(sv->port<=0||sv->port>65535) return 0;
    char q[760]="";
    if(qm){ const char*qe=(hm&&hm>qm)?hm:qm+strlen(qm); size_t ql=(size_t)(qe-qm-1); if(ql>750)ql=750; memcpy(q,qm+1,ql); }
    char tmp[160];
    if(QueryParam(q,"pbk",tmp,160)) U2W(tmp,sv->pbk,96);
    if(QueryParam(q,"sni",tmp,160)) U2W(tmp,sv->sni,96);
    if(QueryParam(q,"sid",tmp,160)) U2W(tmp,sv->sid,32);
    if(QueryParam(q,"flow",tmp,160)) U2W(tmp,sv->flow,48);
    if(QueryParam(q,"fp",tmp,160)) U2W(tmp,sv->fp,24);
    if(QueryParam(q,"type",tmp,160)) U2W(tmp,sv->type,16);
    if(QueryParam(q,"key",tmp,160)) U2W(tmp,sv->key,32);
    char sec[16]=""; QueryParam(q,"security",sec,16);
    sv->isReality=(sv->pbk[0]&&!strcmp(sec,"reality"))?1:0;
    sv->isWS=!wcscmp(sv->type,L"ws");
    if(!sv->isReality&&!sv->isWS) return 0; /* фильтр приложения: только Reality/WS */
    const char*hash=hm;
    char nm[128]="";
    if(hash){ char raw[128]; int i=0; hash++; while(*hash&&i<120) raw[i++]=*hash++; raw[i]=0; PctDecode(raw,nm,128); }
    if(!nm[0]){ char hA[128]; WideCharToMultiByte(CP_UTF8,0,sv->host,-1,hA,128,NULL,NULL); strcpy(nm,hA); }
    U2W(nm,sv->name,96);
    strncpy(sv->raw,uri,sizeof sv->raw-1);
    return 1;
}

/* ---------- base64-подписка ---------- */
static char* b64decode(const char*in,size_t inLen,size_t*outLen){
    static signed char T[256]; static int init=0;
    if(!init){ memset(T,-1,256); const char*A="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for(int i=0;i<64;i++)T[(unsigned char)A[i]]=i; init=1; }
    char*out=(char*)malloc(inLen+4); size_t o=0; int bit=0,acc=0;
    for(size_t i=0;i<inLen;i++){ unsigned char c=(unsigned char)in[i];
        if(c=='='||T[c]<0) continue; acc=(acc<<6)|T[c]; bit+=6;
        if(bit>=8){ bit-=8; out[o++]=(char)((acc>>bit)&0xFF); } }
    out[o]=0; *outLen=o; return out;
}
static void AddServerUri(const char*line){
    if(strncmp(line,"vless://",8)) return;
    Server s;
    if(!ParseVless(line,&s)) return;
    EnterCriticalSection(&g_lock);
    if(nServers<512){
        for(int i=0;i<nServers;i++) if(!strcmp(servers[i].raw,s.raw)){ LeaveCriticalSection(&g_lock); return; }
        servers[nServers++]=s;
    }
    LeaveCriticalSection(&g_lock);
}
static void FeedText(char*data,size_t len){
    int looksB64=1,n=0;
    for(size_t i=0;i<len&&i<512;i++){ unsigned char c=data[i];
        if(c=='\r'||c=='\n'||c==' '||c=='\t') continue;
        if(!(isalnum(c)||strchr("+/=",c))){looksB64=0;break;} n++; }
    if(looksB64&&n>64&&!strstr(data,"vless://")){
        size_t dl; char*dec=b64decode(data,len,&dl);
        if(dec){ free(data); data=dec; len=dl; }
    }
    char*ctx=NULL;
    for(char*tok=strtok_r(data,"\r\n ",&ctx);tok;tok=strtok_r(NULL,"\r\n ",&ctx)) AddServerUri(tok);
    free(data);
}

/* ---------- локальный кэш подписки (portable, рядом с exe) ---------- */
static void CacheFile(wchar_t*dst){ wcscpy(dst,g_exedir); wcscat(dst,L"sub_cache.txt"); }
static void SaveCache(void){
    wchar_t p[MAX_PATH]; CacheFile(p);
    HANDLE f=CreateFileW(p,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(f==INVALID_HANDLE_VALUE) return;
    EnterCriticalSection(&g_lock);
    for(int i=0;i<nServers;i++){ DWORD wr; WriteFile(f,servers[i].raw,(DWORD)strlen(servers[i].raw),&wr,NULL);
        WriteFile(f,"\n",1,&wr,NULL); }
    LeaveCriticalSection(&g_lock);
    CloseHandle(f);
}
static int LoadCache(void){
    wchar_t p[MAX_PATH]; CacheFile(p);
    HANDLE f=CreateFileW(p,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(f==INVALID_HANDLE_VALUE) return 0;
    DWORD sz=GetFileSize(f,NULL),rd=0; if(sz==0||sz==INVALID_FILE_SIZE){CloseHandle(f);return 0;}
    char*buf=(char*)malloc(sz+1); if(!buf){CloseHandle(f);return 0;}
    ReadFile(f,buf,sz,&rd,NULL); CloseHandle(f); buf[rd]=0;
    FeedText(buf,rd); /* FeedText освобождает buf */
    return nServers>0;
}

/* ---------- загрузка источников (порядок как VpnSubscriptionClient.fetchServersSync) ---------- */
static void FetchAll(void){
    for(int round=0;round<2;round++){
        for(int i=0;i<NSOURCES;i++){
            const char*cat=SOURCES[i].cat; const char*u=SOURCES[i].url;
            if(round==0&&strcmp(cat,"PRIMARY")&&strcmp(cat,"VAULT")) continue;
            if(round==1&&!strcmp(cat,"PRIMARY")) continue;
            char*data=NULL; size_t dl=0;
            if(HttpGetUrl(u,15000,&data,&dl)&&data) FeedText(data,dl);
            progressPct=(round*400+(i+1)*400)/(NSOURCES*2);
            if(hMain) InvalidateRect(hMain,NULL,FALSE);
        }
        if(nServers>=10) break; /* добираем открытые зеркала если мало узлов */
    }
    if(nServers==0){
        for(int i=0;i<NSEEDS;i++){ Server s; if(ParseVless(BUILTIN_SEEDS[i],&s)){
            EnterCriticalSection(&g_lock); if(nServers<512) servers[nServers++]=s; LeaveCriticalSection(&g_lock);} }
        U2W("Подписка недоступна — включены встроенные резервные узлы (seeds)",subNote,160);
    } else {
        U2W("",subNote,160);
        SaveCache();
    }
}

/* ---------- ping latency (аналог волн проб AutoSwitchEngine) ---------- */
static DWORD WINAPI PingThread(LPVOID arg){
    WSADATA wd; if(WSAStartup(MAKEWORD(2,2),&wd)) return 0;
    for(;;){
        int cnt; EnterCriticalSection(&g_lock); cnt=nServers; LeaveCriticalSection(&g_lock);
        for(int i=0;i<cnt;i++){
            char hostA[160]; WideCharToMultiByte(CP_UTF8,0,servers[i].host,-1,hostA,160,NULL,NULL);
            struct addrinfo hints,*res=NULL; int lat=-1;
            memset(&hints,0,sizeof hints); hints.ai_family=AF_INET; hints.ai_socktype=SOCK_STREAM;
            if(getaddrinfo(hostA,NULL,&hints,&res)==0&&res){
                ((struct sockaddr_in*)res->ai_addr)->sin_port=htons((unsigned short)servers[i].port);
                SOCKET s=socket(res->ai_family,res->ai_socktype,IPPROTO_TCP);
                if(s!=INVALID_SOCKET){
                    DWORD t0=GetTickCount(); u_long io=1; ioctlsocket(s,FIONBIO,&io);
                    connect(s,res->ai_addr,(int)res->ai_addrlen);
                    fd_set wf; FD_ZERO(&wf); FD_SET(s,&wf);
                    struct timeval tv; tv.tv_sec=2; tv.tv_usec=0;
                    if(select(0,NULL,&wf,NULL,&tv)==1){
                        int err=0; int ol=(int)sizeof err; getsockopt(s,SOL_SOCKET,SO_ERROR,(char*)&err,&ol);
                        lat=err?-1:(int)(GetTickCount()-t0);
                    }
                    closesocket(s);
                }
                freeaddrinfo(res);
            }
            EnterCriticalSection(&g_lock); servers[i].latency=lat; LeaveCriticalSection(&g_lock);
            if(hMain) InvalidateRect(hMain,NULL,FALSE);
        }
        Sleep(30000);
    }
    return 0;
}

/* ---------- выбор лучшего узла (AutoSwitchEngine: min latency) ---------- */
static int BestServer(void){
    int best=-1,bestLat=100000;
    EnterCriticalSection(&g_lock);
    for(int i=0;i<nServers;i++)
        if(servers[i].latency>=0&&servers[i].latency<bestLat){bestLat=servers[i].latency;best=i;}
    LeaveCriticalSection(&g_lock);
    return best;
}

/* ---------- генерация конфига Xray (аналог XrayConfigGenerator) ---------- */
static int WriteFileStr(const wchar_t*path,const char*text){
    HANDLE f=CreateFileW(path,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    if(f==INVALID_HANDLE_VALUE) return 0;
    DWORD wr; WriteFile(f,text,(DWORD)strlen(text),&wr,NULL); CloseHandle(f);
    return wr==(DWORD)strlen(text);
}
static int WriteXrayConfig(Server*sv){
    char pbkA[96],sniA[96],sidA[32],fpA[24],uuidA[64],hostA[128],flowA[48],keyA[32];
    WideCharToMultiByte(CP_UTF8,0,sv->pbk,-1,pbkA,96,NULL,NULL);
    WideCharToMultiByte(CP_UTF8,0,sv->sni,-1,sniA,96,NULL,NULL);
    WideCharToMultiByte(CP_UTF8,0,sv->sid,-1,sidA,32,NULL,NULL);
    WideCharToMultiByte(CP_UTF8,0,sv->fp,-1,fpA,24,NULL,NULL);
    WideCharToMultiByte(CP_UTF8,0,sv->uuid,-1,uuidA,64,NULL,NULL);
    WideCharToMultiByte(CP_UTF8,0,sv->host,-1,hostA,128,NULL,NULL);
    WideCharToMultiByte(CP_UTF8,0,sv->flow,-1,flowA,48,NULL,NULL);
    WideCharToMultiByte(CP_UTF8,0,sv->key,-1,keyA,32,NULL,NULL);
    char cfg[4096];
    const char* routing="\"routing\":{\"rules\":["
        "{\"type\":\"field\",\"domain\":[\"geosite:private\",\"geosite:category-ru\",\"full:llazyrin.online\"],\"outboundTag\":\"direct\"},"
        "{\"type\":\"field\",\"ip\":[\"geoip:private\",\"geoip:ru\"],\"outboundTag\":\"direct\"}]}";
    if(sv->isReality){
        snprintf(cfg,sizeof cfg,
         "{\"log\":{\"loglevel\":\"warning\"},\"dns\":{\"servers\":[\"1.1.1.1\",\"8.8.8.8\"]},"
         "\"inbounds\":[{\"tag\":\"socks\",\"port\":10808,\"protocol\":\"socks\",\"settings\":{\"udp\":true}}],"
         "\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"%s\",\"port\":%d,\"users\":[{\"id\":\"%s\",\"encryption\":\"none\",\"flow\":\"%s\"}]}]},"
         "\"streamSettings\":{\"network\":\"tcp\",\"security\":\"reality\",\"realitySettings\":{\"serverName\":\"%s\",\"fingerprint\":\"%s\",\"publicKey\":\"%s\",\"shortId\":\"%s\",\"spiderX\":\"/\"}}},"
         "{\"protocol\":\"freedom\",\"tag\":\"direct\"}],%s}",
         hostA,sv->port,uuidA,flowA[0]?flowA:"none",
         sniA[0]?sniA:hostA,fpA[0]?fpA:"chrome",pbkA,sidA,routing);
    } else {
        snprintf(cfg,sizeof cfg,
         "{\"log\":{\"loglevel\":\"warning\"},\"dns\":{\"servers\":[\"1.1.1.1\",\"8.8.8.8\"]},"
         "\"inbounds\":[{\"tag\":\"socks\",\"port\":10808,\"protocol\":\"socks\",\"settings\":{\"udp\":true}}],"
         "\"outbounds\":[{\"protocol\":\"vless\",\"tag\":\"proxy\",\"settings\":{\"vnext\":[{\"address\":\"%s\",\"port\":%d,\"users\":[{\"id\":\"%s\",\"encryption\":\"none\"}]}]},"
         "\"streamSettings\":{\"network\":\"ws\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"%s\"},\"wsSettings\":{\"path\":\"/%s\",\"headers\":{\"Host\":\"%s\"}}}},"
         "{\"protocol\":\"freedom\",\"tag\":\"direct\"}],%s}",
         hostA,sv->port,uuidA,sniA[0]?sniA:hostA,keyA,hostA,routing);
    }
    return WriteFileStr(g_cfgPath,cfg);
}

/* ---------- скачивание ядра (xray + wintun) при первом запуске ---------- */
typedef struct { DWORD sig; WORD ver,nDisk,cEnt,cEntDisk; DWORD dirRva; } E_OI;
typedef struct { WORD len,mVer,flags,method,ftime,fdate; DWORD crc,cSz,cSzRaw; WORD nLen,xLen,nCL,oCL,nDH,oDH; } E_CEN;
typedef struct { WORD len,flag,method,ftime,fdate; DWORD crc,cSz,cSzRaw; WORD nLen,xLen; } E_LFH;
static int ExtractFromZip(const wchar_t*zip,const char*memberWanted,const wchar_t*outName){
    HANDLE f=CreateFileW(zip,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
    if(f==INVALID_HANDLE_VALUE) return 0;
    DWORD sz=GetFileSize(f,NULL),rd=0; if(sz<64){CloseHandle(f);return 0;}
    char*b=(char*)malloc(sz); if(!b){CloseHandle(f);return 0;}
    ReadFile(f,b,sz,&rd,NULL); CloseHandle(f);
    int found=0; char*eod=NULL;
    for(long i=(long)sz-22;i>=0;i--) if(!memcmp(b+i,"PK\x05\x06",4)){eod=b+i;break;}
    if(eod){
        E_OI*oi=(E_OI*)eod; WORD n=oi->cEnt; DWORD off=oi->dirRva;
        for(WORD k=0;k<n;k++){
            if(off+(DWORD)sizeof(E_CEN)>sz) break;
            E_CEN*ce=(E_CEN*)(b+off); if(memcmp(ce,"PK\x01\x02",4)) break;
            char nm[256]; int ml=ce->nLen<255?ce->nLen:255;
            if(off+(DWORD)sizeof(E_CEN)+(DWORD)ml+ce->xLen+ce->nCL>sz) break;
            memcpy(nm,b+off+(DWORD)sizeof(E_CEN)+ce->xLen+ce->nCL,ml); nm[ml]=0;
            int match=!strcmp(nm,memberWanted);
            if(!match){ char*sl=strrchr(nm,'/'); if(sl&&!strcmp(sl+1,memberWanted)) match=1; }
            if(match&&ce->oDH+(DWORD)30<=sz){
                E_LFH*lh=(E_LFH*)(b+ce->oDH);
                BYTE*data=(BYTE*)b+ce->oDH+30+lh->nLen+lh->xLen;
                HANDLE o=CreateFileW(outName,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
                if(o!=INVALID_HANDLE_VALUE){
                    if(lh->method==0){ DWORD wr; WriteFile(o,data,lh->cSz,&wr,NULL); found=(wr==lh->cSz); }
                    else {
                        typedef long (__stdcall *RDB)(unsigned long,unsigned char*,unsigned long,unsigned char*,unsigned long,unsigned long*);
                        RDB rdb=(RDB)GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"RtlDecompressBuffer");
                        ULONG unc=0; DWORD csz=ce->cSzRaw?ce->cSzRaw:16u*1024*1024;
                        BYTE*ob=(BYTE*)malloc(csz+64);
                        if(rdb&&ob&&rdb(0x00000001 /*RAW*/,ob,csz+64,data,lh->cSz,&unc)==0){
                            DWORD wr; WriteFile(o,ob,unc,&wr,NULL); found=(wr==unc);
                        }
                        free(ob);
                    }
                    CloseHandle(o);
                }
                break;
            }
            off+=(DWORD)sizeof(E_CEN)+ce->nLen+ce->xLen+ce->nCL;
        }
    }
    free(b); return found;
}
static int DownloadUrlToFile(const char*url,const wchar_t*dest,int timeoutMs){
    char*data=NULL;size_t dl=0;
    if(!HttpGetUrl(url,timeoutMs,&data,&dl)||!data) return 0;
    HANDLE o=CreateFileW(dest,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
    int ok=0;
    if(o!=INVALID_HANDLE_VALUE){DWORD wr;WriteFile(o,data,(DWORD)dl,&wr,NULL);ok=(wr==(DWORD)dl);CloseHandle(o);}
    free(data);
    return ok;
}
static int EnsureBinaries(void){
    wcscpy(g_wintunPath,g_exedir); wcscat(g_wintunPath,L"wintun.dll");
    wcscpy(g_xrayPath,g_exedir);   wcscat(g_xrayPath,L"xray.exe");
    if(GetFileAttributesW(g_wintunPath)!=INVALID_FILE_ATTRIBUTES&&GetFileAttributesW(g_xrayPath)!=INVALID_FILE_ATTRIBUTES) return 1;
    SetStatus(L"Первый запуск: скачивание ядра Xray + Wintun…");
    wchar_t zip[MAX_PATH]; wcscpy(zip,g_exedir); wcscat(zip,L"xray-win.zip");
    if(GetFileAttributesW(zip)==INVALID_FILE_ATTRIBUTES)
        DownloadUrlToFile("https://github.com/XTLS/Xray-core/releases/latest/download/Xray-windows-64.zip",zip,180000);
    ExtractFromZip(zip,"xray.exe",g_xrayPath);
    if(GetFileAttributesW(g_wintunPath)==INVALID_FILE_ATTRIBUTES)
        DownloadUrlToFile("https://download.wintun.net/builds/wintun-0.14.1.zip",zip,120000),
        ExtractFromZip(zip,"wintun.dll",g_wintunPath);
    return GetFileAttributesW(g_xrayPath)!=INVALID_FILE_ATTRIBUTES&&GetFileAttributesW(g_wintunPath)!=INVALID_FILE_ATTRIBUTES;
}

/* ---------- управление подключением ---------- */
static void StopVpn(void){
    if(g_running){ TerminateProcess(g_pi.hProcess,(DWORD)-1); CloseHandle(g_pi.hProcess); CloseHandle(g_pi.hThread); g_running=FALSE; }
    state=ST_READY; g_connSince=0;
    SetStatus(L"Отключено");
    if(hMain) InvalidateRect(hMain,NULL,TRUE);
}
static void StartVpn(void){
    if(state==ST_CONNECTED||state==ST_CONNECTING){ StopVpn(); return; }
    if(state==ST_LOADING){ return; }
    int idx=(selIdx>=0)?selIdx:BestServer();
    if(idx<0){ EnterCriticalSection(&g_lock); idx=nServers?0:-1; LeaveCriticalSection(&g_lock); }
    if(idx<0){ state=ST_ERROR; SetStatus(L"Нет доступных узлов — проверьте интернет"); return; }
    state=ST_CONNECTING; SetStatus(L"Подключение…"); if(hMain)InvalidateRect(hMain,NULL,TRUE);
    if(!EnsureBinaries()){ state=ST_ERROR; SetStatus(L"Не удалось скачать ядро (xray/wintun)"); if(hMain)InvalidateRect(hMain,NULL,TRUE); return; }
    if(!WriteXrayConfig(&servers[idx])){ state=ST_ERROR; SetStatus(L"Ошибка записи конфига"); return; }
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    memset(&si,0,sizeof si); si.cb=sizeof si; memset(&pi,0,sizeof pi);
    wchar_t cmd[MAX_PATH*3];
    swprintf(cmd,MAX_PATH*3,L"\"%s\" -c \"%s\"",g_xrayPath,g_cfgPath);
    if(!CreateProcessW(NULL,cmd,NULL,NULL,FALSE,CREATE_NO_WINDOW,NULL,g_exedir,&si,&pi)){
        state=ST_ERROR; SetStatus(L"xray.exe не запустился — запустите от администратора (нужен TUN)"); if(hMain)InvalidateRect(hMain,NULL,TRUE); return;
    }
    g_pi=pi; g_running=TRUE; g_connSince=time(NULL);
    state=ST_CONNECTED;
    wchar_t st[160]; swprintf(st,160,L"Подключено · %s",servers[idx].name);
    SetStatus(st);
    if(hMain)InvalidateRect(hMain,NULL,TRUE);
}

/* ---------- UI ---------- */
static void DrawRoundRect(HDC dc,int x,int y,int w,int h,int r,COLORREF fill){
    HRGN rg=CreateRoundRectRgn(x,y,x+w,y+h,r,r);
    HBRUSH br=CreateSolidBrush(fill);
    FillRgn(dc,rg,br);
    DeleteObject(br); DeleteObject(rg);
}
static void OnPaint(HWND hwnd){
    PAINTSTRUCT ps; HDC raw=BeginPaint(hwnd,&ps);
    RECT rc; GetClientRect(hwnd,&rc);
    HDC mem=CreateCompatibleDC(raw);
    HBITMAP bmp=CreateCompatibleBitmap(raw,rc.right,rc.bottom);
    HBITMAP old=(HBITMAP)SelectObject(mem,bmp);
    HDC dc=mem;
    HBRUSH bg=CreateSolidBrush(C_BG); FillRect(dc,&rc,bg); DeleteObject(bg);
    SetBkMode(dc,TRANSPARENT);

    /* header */
    SelectObject(dc,fBig); SetTextColor(dc,C_TEXT);
    RECT hr={24,18,rc.right-24,54}; DrawTextW(dc,L"llazyrinVPN",-1,&hr,DT_LEFT|DT_SINGLELINE);
    SelectObject(dc,fTiny); SetTextColor(dc,C_SUB);
    RECT vr={24,52,rc.right-24,70}; DrawTextW(dc,L"v" APP_VER " · Windows Portable · VLESS Reality",-1,&vr,DT_LEFT|DT_SINGLELINE);

    /* power button */
    int by=86,bh=110;
    COLORREF btnCol=(state==ST_CONNECTED)?C_RED:(state==ST_CONNECTING?C_ORANGE:C_ACCENT);
    DrawRoundRect(dc,rc.right/2-70,by,140,bh,24,C_CARD);
    HPEN pen=CreatePen(PS_SOLID,4,btnCol); HBRUSH nb=(HBRUSH)GetStockObject(NULL_BRUSH);
    HPEN op=(HPEN)SelectObject(dc,pen); HBRUSH ob=(HBRUSH)SelectObject(dc,nb);
    Ellipse(dc,rc.right/2-34,by+16,rc.right/2+34,by+84);
    SelectObject(dc,op); SelectObject(dc,ob); DeleteObject(pen);
    SelectObject(dc,fMed); SetTextColor(dc,btnCol);
    RECT br2={rc.right/2-70,by+bh-28,rc.right/2+70,by+bh-6};
    const wchar_t*bt=(state==ST_CONNECTED)?L"ОТКЛЮЧИТЬ":(state==ST_CONNECTING?L"ПОДКЛЮЧЕНИЕ…":(state==ST_LOADING?L"ЗАГРУЗКА…":L"ПОДКЛЮЧИТЬ"));
    DrawTextW(dc,bt,-1,&br2,DT_CENTER|DT_SINGLELINE);

    /* статус */
    SelectObject(dc,fSmall); SetTextColor(dc,state==ST_ERROR?C_RED:(state==ST_CONNECTED?C_ACCENT:C_SUB));
    RECT sr={24,by+bh+12,rc.right-24,by+bh+34};
    DrawTextW(dc,statusLine,-1,&sr,DT_CENTER|DT_SINGLELINE|DT_END_ELLIPSIS);
    if(subNote[0]){ SelectObject(dc,fTiny); SetTextColor(dc,C_ORANGE);
        RECT nr={24,by+bh+34,rc.right-24,by+bh+52}; DrawTextW(dc,subNote,-1,&nr,DT_CENTER|DT_SINGLELINE); }

    /* прогресс загрузки */
    int ly=by+bh+56;
    if(state==ST_LOADING){
        int py=ly;
        DrawRoundRect(dc,40,py,rc.right-80,10,5,C_CARD2);
        if(progressPct>0){ DrawRoundRect(dc,40,py,(rc.right-80)*progressPct/100,10,5,C_ACCENT); }
        ly+=20;
    }

    /* список серверов */
    SelectObject(dc,fTiny); SetTextColor(dc,C_SUB);
    RECT lr={24,ly,rc.right-24,ly+18};
    wchar_t lh[96]; int cnt; EnterCriticalSection(&g_lock); cnt=nServers; LeaveCriticalSection(&g_lock);
    swprintf(lh,96,L"Узлы (%d) · клик — выбрать · двойной клик — подключить",cnt);
    DrawTextW(dc,lh,-1,&lr,DT_LEFT|DT_SINGLELINE);
    int rowY=ly+24,rowH=34,maxRows=(rc.bottom-rowY-64)/rowH;
    for(int i=0;i<maxRows&&topIdx+i<cnt;i++){
        int si=topIdx+i;
        RECT rr={20,rowY+i*rowH,rc.right-20,rowY+(i+1)*rowH-4};
        DrawRoundRect(dc,rr.left,rr.top,rr.right-rr.left,rr.bottom-rr.top,8,(si==selIdx)?C_CARD2:C_CARD);
        Server*sp=&servers[si];
        SelectObject(dc,fSmall); SetTextColor(dc,C_TEXT);
        RECT tr={rr.left+12,rr.top+2,rr.right-120,rr.bottom-14};
        DrawTextW(dc,sp->name,-1,&tr,DT_LEFT|DT_SINGLELINE|DT_END_ELLIPSIS);
        SelectObject(dc,fTiny); SetTextColor(dc,C_SUB);
        RECT tr2={rr.left+12,rr.top+17,rr.right-120,rr.bottom};
        wchar_t sub2[160]; swprintf(sub2,160,L"%s:%d · %s",sp->host,sp->port,sp->isReality?L"Reality":L"WS");
        DrawTextW(dc,sub2,-1,&tr2,DT_LEFT|DT_SINGLELINE);
        int lat; EnterCriticalSection(&g_lock); lat=sp->latency; LeaveCriticalSection(&g_lock);
        SelectObject(dc,fSmall);
        SetTextColor(dc,lat<0?C_RED:(lat<120?C_ACCENT:(lat<300?C_ORANGE:C_RED)));
        RECT pr={rr.right-112,rr.top+8,rr.right-14,rr.bottom};
        wchar_t ptx[32]; if(lat<0) wcscpy(ptx,L"—"); else swprintf(ptx,32,L"%d ms",lat);
        DrawTextW(dc,ptx,-1,&pr,DT_RIGHT|DT_SINGLELINE);
    }

    /* footer */
    SelectObject(dc,fTiny); SetTextColor(dc,C_SUB);
    RECT fr={24,rc.bottom-52,rc.right-24,rc.bottom-34};
    if(state==ST_CONNECTED){
        time_t el=time(NULL)-g_connSince; wchar_t ft[96];
        swprintf(ft,96,L"В сети: %02d:%02d:%02d",(int)(el/3600),(int)(el/60)%60,(int)el%60);
        DrawTextW(dc,ft,-1,&fr,DT_LEFT|DT_SINGLELINE);
    } else DrawTextW(dc,L"Портативно: конфиги и кэш хранятся рядом с exe",-1,&fr,DT_LEFT|DT_SINGLELINE);
    RECT fr2={24,rc.bottom-34,rc.right-24,rc.bottom-14};
    DrawTextW(dc,L"Источники: vpn.llazyrin.ru/sub · llazyrin.online API · GitHub-подписки · seeds",-1,&fr2,DT_LEFT|DT_SINGLELINE);

    BitBlt(raw,0,0,rc.right,rc.bottom,dc,0,0,SRCCOPY);
    SelectObject(mem,old); DeleteObject(bmp); DeleteDC(mem);
    EndPaint(hwnd,&ps);
}

static LRESULT CALLBACK WndProc(HWND hwnd,UINT msg,WPARAM wp,LPARAM lp){
    switch(msg){
    case WM_CREATE:{
        NONCLIENTMETRICSW ncm; ncm.cbSize=sizeof ncm; SystemParametersInfoW(SPI_GETNONCLIENTMETRICS,sizeof ncm,&ncm,0);
        fBig=CreateFontW(-26,0,0,0,FW_BOLD,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,ncm.lfMessageFont.lfFaceName);
        fMed=CreateFontW(-16,0,0,0,FW_BOLD,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,ncm.lfMessageFont.lfFaceName);
        fSmall=CreateFontW(-15,0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,ncm.lfMessageFont.lfFaceName);
        fTiny=CreateFontW(-12,0,0,0,FW_NORMAL,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,ncm.lfMessageFont.lfFaceName);
        SetTimer(hwnd,1,1000,NULL);
        return 0;
    }
    case WM_TIMER:{ static int tick=0; tick++;
        if(state==ST_CONNECTED&&(tick%2==0)){ RECT tr={20,WNDH-60,WNDW-20,WNDH}; InvalidateRect(hwnd,&tr,FALSE);}
        return 0; }
    case WM_PAINT: OnPaint(hwnd); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_LBUTTONDBLCLK: case WM_LBUTTONDOWN:{
        int x=LOWORD(lp),y=HIWORD(lp);
        if(x>=WNDW/2-70&&x<=WNDW/2+70&&y>=86&&y<=196){ StartVpn(); return 0; }
        int ly=196+((state==ST_LOADING)?76:56),rowH=34;
        if(y>ly+24){
            int row=(y-ly-24)/rowH;
            EnterCriticalSection(&g_lock);
            int idx=topIdx+row;
            if(row>=0&&idx<nServers){ selIdx=idx; if(msg==WM_LBUTTONDBLCLK){LeaveCriticalSection(&g_lock);StartVpn();return 0;} }
            LeaveCriticalSection(&g_lock);
            InvalidateRect(hwnd,NULL,FALSE);
        }
        return 0;
    }
    case WM_MOUSEWHEEL:{
        int d=GET_WHEEL_DELTA_WPARAM(wp)/WHEEL_DELTA;
        EnterCriticalSection(&g_lock);
        topIdx-=d; if(topIdx<0)topIdx=0; if(topIdx>nServers-1)topIdx=nServers>1?nServers-1:0;
        LeaveCriticalSection(&g_lock);
        InvalidateRect(hwnd,NULL,FALSE); return 0;
    }
    case WM_DESTROY: PostQuitMessage(0); return 0;
    }
    return DefWindowProcW(hwnd,msg,wp,lp);
}

/* ---------- фоновая загрузка ---------- */
static DWORD WINAPI LoadThread(LPVOID a){
    (void)a;
    state=ST_LOADING; SetStatus(L"Загрузка подписки…"); if(hMain)InvalidateRect(hMain,NULL,TRUE);
    if(LoadCache()){ /* кэш есть — показываем сразу, обновляем в фоне */
        wchar_t cs[96]; swprintf(cs,96,L"Кэш: %d узлов, обновление…",nServers); SetStatus(cs);
        FetchAll();
    } else FetchAll();
    state=ST_READY;
    wchar_t st[96]; swprintf(st,96,L"Загружено узлов: %d",nServers); SetStatus(st);
    CreateThread(NULL,0,PingThread,NULL,0,NULL);
    if(hMain)InvalidateRect(hMain,NULL,TRUE);
    return 0;
}

int WINAPI WinMain(HINSTANCE hi,HINSTANCE pp,LPSTR cl,int sw){
    (void)pp;(void)cl;(void)sw;
    InitializeCriticalSection(&g_lock);
    wchar_t exepath[MAX_PATH]; GetModuleFileNameW(NULL,exepath,MAX_PATH);
    wcscpy(g_exedir,exepath); wchar_t*s=wcsrchr(g_exedir,'\\'); if(s)s[1]=0;
    wcscpy(g_cfgPath,g_exedir); wcscat(g_cfgPath,L"config.json");
    CoInitialize(NULL);
    WNDCLASSW wc; memset(&wc,0,sizeof wc);
    wc.lpfnWndProc=WndProc; wc.hInstance=hi; wc.hCursor=LoadCursor(NULL,IDC_ARROW);
    wc.hbrBackground=NULL; wc.lpszClassName=L"llazyrinWin";
    RegisterClassW(&wc);
    hMain=CreateWindowExW(0,wc.lpszClassName,L"llazyrinVPN",WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX,
        CW_USEDEFAULT,CW_USEDEFAULT,WNDW,WNDH,NULL,NULL,hi,NULL);
    ShowWindow(hMain,SW_SHOW);
    CreateThread(NULL,0,LoadThread,NULL,0,NULL);
    MSG m; while(GetMessageW(&m,NULL,0,0)){ TranslateMessage(&m); DispatchMessageW(&m); }
    StopVpn(); CoUninitialize();
    return 0;
}
