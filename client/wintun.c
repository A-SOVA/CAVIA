/* wintun.c — TUN-режим (wintun.dll, права администратора) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

static int EnsureWintun(const wchar_t* exedir){
    wchar_t path[MAX_PATH]; wcscpy(path,exedir); wcscat(path,L"wintun.dll");
    if(GetFileAttributesW(path)!=INVALID_FILE_ATTRIBUTES) return 1;
    const wchar_t* url=L"https://github.com/SecularBob/Wintun/raw/refs/heads/main/bin/x64/wintun.dll";
    char* data=NULL; size_t dl=0;
    HINTERNET hs=WinHttpOpen(L"llazyrinVPN/1.0",WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0);
    if(!hs) return 0;
    URL_COMPONENTS uc; wchar_t wurl[1024]; char host[256],pathA[768];
    MultiByteToWideChar(CP_UTF8,0,url,-1,wurl,1024);
    memset(&uc,0,sizeof uc); uc.dwStructSize=sizeof uc;
    uc.lpszHostName=host; uc.dwHostNameLength=255; uc.lpszUrlPath=pathA; uc.dwUrlPathLength=767;
    if(!WinHttpCrackUrl(wurl,0,0,&uc)){WinHttpCloseHandle(hs);return 0;}
    HINTERNET hc=WinHttpConnect(hs,uc.lpszHostName,(INTERNET_PORT)uc.nPort,0);
    if(!hc){WinHttpCloseHandle(hs);return 0;}
    HINTERNET hr=WinHttpOpenRequest(hc,L"GET",uc.lpszUrlPath,NULL,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE);
    if(!hr){WinHttpCloseHandle(hc);WinHttpCloseHandle(hs);return 0;}
    if(WinHttpSendRequest(hr,WINHTTP_NO_ADDITIONAL_HEADERS,0,WINHTTP_NO_REQUEST_DATA,0,0,0)&&WinHttpReceiveResponse(hr,NULL)){
        DWORD avail=0,got=0; size_t cap=65536,len=0; char* buf=(char*)malloc(cap);
        while(WinHttpQueryDataAvailable(hr,&avail)&&avail){
            if(len+avail+1>cap){ cap=(len+avail+1)*2; char* nb=(char*)realloc(buf,cap); if(!nb)break; buf=nb; }
            if(!WinHttpReadData(hr,buf+len,avail,&got)) break; len+=got;
        }
        buf[len]=0; data=buf; dl=len;
    }
    if(hr)WinHttpCloseHandle(hr); if(hc)WinHttpCloseHandle(hc); if(hs)WinHttpCloseHandle(hs);
    if(data&&dl>10000){
        HANDLE f=CreateFileW(path,GENERIC_WRITE,0,NULL,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,NULL);
        if(f!=INVALID_HANDLE_VALUE){ DWORD wr; WriteFile(f,data,(DWORD)dl,&wr,NULL); CloseHandle(f); free(data); return 1; }
    }
    if(data)free(data);
    return 0;
}