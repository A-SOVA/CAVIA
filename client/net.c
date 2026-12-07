/* net.c — WinHTTP, парсер vless://, base64-подписки, дедуп по IP */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>

typedef struct { char host[128]; int port; char uuid[64]; char pbk[96]; char sni[96]; char sid[32]; char flow[48]; char fp[24]; char type[16]; char key[32]; int isReality; char raw[900]; } Server;

static int HttpGetUrl(const char* url, int timeoutMs, char** out, size_t* outLen){
    wchar_t wurl[1024]; URL_COMPONENTS uc; char host[256], path[768];
    int ok=0; HINTERNET hs=NULL, hc=NULL, hr=NULL; char* buf=NULL; size_t cap=65536, len=0;
    MultiByteToWideChar(CP_UTF8,0,url,-1,wurl,1024);
    memset(&uc,0,sizeof uc); uc.dwStructSize=sizeof uc;
    uc.lpszHostName=host; uc.dwHostNameLength=255; uc.lpszUrlPath=path; uc.dwUrlPathLength=767;
    if(!WinHttpCrackUrl(wurl,0,0,&uc)) return 0;
    BOOL secure=(uc.nScheme==INTERNET_SCHEME_HTTPS);
    hs=WinHttpOpen(L"okhttp/4.12",WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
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
        if(len+avail+1>cap){ size_t nc=(len+avail+1)*2; char* nb=(char*)realloc(buf,nc); if(!nb)break; buf=nb; cap=nc; }
        if(!WinHttpReadData(hr,buf+len,avail,&got)) break; len+=got; }
    buf[len]=0; *out=buf; *outLen=len; ok=1; buf=NULL;
done:
    if(hr)WinHttpCloseHandle(hr); if(hc)WinHttpCloseHandle(hc); if(hs)WinHttpCloseHandle(hs);
    if(buf)free(buf);
    return ok;
}

static int QueryParam(const char*q,const char*k,char*out,int n){
    const char*p=q; size_t kl=strlen(k);
    while((p=strstr(p,k))){ if((p==q||p[-1]=='&')&&p[kl]=='='){ p+=kl+1; int i=0;
            while(*p&&*p!='&'&&i<n-1) out[i++]=*p++; out[i]=0; return i>0; } p++; }
    return 0;
}
static int ParseVless(const char* uri, Server* sv){
    memset(sv,0,sizeof *sv);
    if(strncmp(uri,"vless://",8)) return 0;
    const char* at=strchr(uri+8,'@'); if(!at) return 0;
    size_t ul=(size_t)(at-(uri+8)); if(ul>=sizeof sv->uuid||ul<32) return 0;
    memcpy(sv->uuid,uri+8,ul); sv->uuid[ul]=0;
    const char* sp=at+1, *qm=strchr(sp,'?'), *hm=strchr(sp,'#');
    const char* end=qm?qm:(hm?hm:sp+strlen(sp));
    const char* sc=sp; while(sc<end&&*sc&&*sc!=':') sc++;
    if(sc==end||*sc!=':') return 0;
    size_t hl=(size_t)(sc-sp); if(hl==0||hl>=sizeof sv->host) return 0;
    memcpy(sv->host,sp,hl); sv->host[hl]=0;
    sv->port=atoi(sc+1); if(sv->port<=0||sv->port>65535) return 0;
    char q[760]=""; if(qm){ const char* qe=hm&&hm>qm?hm:qm+strlen(qm); size_t ql=(size_t)(qe-qm-1); if(ql>750)ql=750; memcpy(q,qm+1,ql); }
    char tmp[160];
    if(QueryParam(q,"pbk",tmp,160)) strcpy(sv->pbk,tmp);
    if(QueryParam(q,"sni",tmp,160)) strcpy(sv->sni,tmp);
    if(QueryParam(q,"sid",tmp,160)) strcpy(sv->sid,tmp);
    if(QueryParam(q,"flow",tmp,160)) strcpy(sv->flow,tmp);
    if(QueryParam(q,"fp",tmp,160)) strcpy(sv->fp,tmp);
    if(QueryParam(q,"type",tmp,160)) strcpy(sv->type,tmp);
    if(QueryParam(q,"key",tmp,160)) strcpy(sv->key,tmp);
    char sec[16]; QueryParam(q,"security",sec,16);
    sv->isReality=(sv->pbk[0]&&!strcmp(sec,"reality"))?1:0;
    if(!sv->isReality&&strcmp(sv->type,"ws")!=0) return 0;
    const char* hash=hm?hm:(qm?strchr(qm,'#'):NULL);
    char nm[128]=""; if(hash){ int i=0; hash++; while(*hash&&i<120) nm[i++]=*hash++; nm[i]=0; }
    if(!nm[0]) strcpy(nm,sv->host);
    strncpy(sv->raw,uri,sizeof sv->raw-1);
    return 1;
}
static char* b64decode(const char* in, size_t inLen, size_t* outLen){
    static signed char T[256]; static int init=0;
    if(!init){ memset(T,-1,256); const char*A="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for(int i=0;i<64;i++)T[(unsigned char)A[i]]=i; init=1; }
    char* out=(char*)malloc(inLen+4); size_t o=0; int bit=0,acc=0;
    for(size_t i=0;i<inLen;i++){ unsigned char c=(unsigned char)in[i];
        if(c=='='||T[c]<0) continue; acc=(acc<<6)|T[c]; bit+=6;
        if(bit>=8){ bit-=8; out[o++]=(char)((acc>>bit)&0xFF); } }
    out[o]=0; *outLen=o; return out;
}
static void FeedLine(char* line, Server* servers, int* n){
    if(strncmp(line,"vless://",8)!=0) return;
    Server s; if(!ParseVless(line,&s)) return;
    for(int i=0;i<*n;i++) if(strcmp(servers[i].raw,s.raw)==0) return;
    if(*n<512) servers[(*n)++]=s;
}
static void FeedText(char* data, size_t len, Server* servers, int* n){
    int looksB64=1, nn=0;
    for(size_t i=0;i<len&&i<512;i++){ unsigned char c=data[i];
        if(c=='\r'||c=='\n'||c==' '||c=='\t') continue;
        if(!(isalnum(c)||strchr("+/=",c))){looksB64=0;break;} nn++; }
    if(looksB64&&nn>64&&!strstr(data,"vless://")){
        size_t dl; char* dec=b64decode(data,len,&dl);
        if(dec){ free(data); data=dec; len=dl; }
    }
    char* ctx=NULL;
    for(char* tok=strtok_r(data,"\r\n ",&ctx);tok;tok=strtok_r(NULL,"\r\n ",&ctx)) FeedLine(tok,servers,n);
    free(data);
}