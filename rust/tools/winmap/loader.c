

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <io.h>
#include <winhttp.h>
#pragma comment(lib, "winhttp.lib")

static BYTE *g_base;
static IMAGE_TLS_DIRECTORY64 *g_tls;
static DWORD g_tls_index = TLS_OUT_OF_INDEXES;
static DWORD g_fls = FLS_OUT_OF_INDEXES;
static BOOL g_tls_ready;
static BOOL g_callbacks_done;
static volatile int in_tls_init;

static LONG WINAPI CrashHandler(EXCEPTION_POINTERS *ep) {
    if (in_tls_init) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    void *addr = ep->ExceptionRecord->ExceptionAddress;
    char mod[MAX_PATH] = "?";
    HMODULE hm = NULL;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           (LPCSTR)addr, &hm))
        GetModuleFileNameA(hm, mod, sizeof(mod));
    printf("EXCEPTION code=0x%lx addr=%p off=%lld target=%p access=%llu mod=%s base=%p\n",
           (unsigned long)code, addr, (long long)((BYTE *)addr - g_base),
           ep->ExceptionRecord->NumberParameters > 1 ? (void *)ep->ExceptionRecord->ExceptionInformation[1] : NULL,
           (unsigned long long)(ep->ExceptionRecord->NumberParameters > 0 ? ep->ExceptionRecord->ExceptionInformation[0] : 0),
           mod, (void *)hm);
    fflush(stdout);
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef void (*TLS_CB)(PVOID, DWORD, PVOID);
typedef HANDLE (WINAPI *fnCreateThread)(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
static fnCreateThread real_CreateThread;
typedef void (WINAPI *fnExit)(UINT);
static fnExit real_ExitProcess;
static fnExit real_ExitThread;

static void arm_slot_clear(void);

static void clear_my_slot(void) {
    if (g_tls_ready && g_tls) ((PVOID *)__readgsqword(0x58))[g_tls_index] = NULL;
}

static void WINAPI ShimExitProcess(UINT code) {
    arm_slot_clear();
    real_ExitProcess(code);
}

static void WINAPI ShimExitThread(UINT code) {
    arm_slot_clear();
    real_ExitThread(code);
}

static BOOL is_kernel_dll(const char *name) {
    return _stricmp(name, "kernel32.dll") == 0 || _stricmp(name, "kernelbase.dll") == 0;
}

static void apply_relocs(BYTE *base, IMAGE_DATA_DIRECTORY *dir, ULONGLONG delta) {
    if (!dir->Size || !delta) return;
    IMAGE_BASE_RELOCATION *rel = (void *)(base + dir->VirtualAddress);
    BYTE *end = (BYTE *)rel + dir->Size;
    while ((BYTE *)rel < end && rel->SizeOfBlock) {
        WORD *entry = (WORD *)(rel + 1);
        int count = (rel->SizeOfBlock - sizeof(*rel)) / sizeof(WORD);
        for (int i = 0; i < count; i++) {
            int type = entry[i] >> 12;
            DWORD off = entry[i] & 0xFFF;
            ULONGLONG *slot = (ULONGLONG *)(base + rel->VirtualAddress + off);
            if (type == IMAGE_REL_BASED_DIR64) *slot += delta;
            else if (type == IMAGE_REL_BASED_HIGHLOW) *(DWORD *)slot += (DWORD)delta;
        }
        rel = (IMAGE_BASE_RELOCATION *)((BYTE *)rel + rel->SizeOfBlock);
    }
}

static void fix_imports(BYTE *base, IMAGE_DATA_DIRECTORY *dir) {
    if (!dir->Size) return;
    IMAGE_IMPORT_DESCRIPTOR *desc = (void *)(base + dir->VirtualAddress);
    for (; desc->Name; desc++) {
        const char *dll = (const char *)(base + desc->Name);
        HMODULE mod = LoadLibraryA(dll);
        if (!mod) { printf("LoadLibrary %s failed\n", dll); continue; }
        ULONGLONG *oft = (ULONGLONG *)(base + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk));
        ULONGLONG *iat = (ULONGLONG *)(base + desc->FirstThunk);
        for (; *oft; oft++, iat++) {
            if ((*oft) >> 63) *iat = (ULONGLONG)GetProcAddress(mod, (LPCSTR)((*oft) & 0xFFFF));
            else {
                IMAGE_IMPORT_BY_NAME *name = (void *)(base + (DWORD)(*oft));
                *iat = (ULONGLONG)GetProcAddress(mod, (LPCSTR)name->Name);
                if (!*iat) printf("missing %s!%s\n", dll, name->Name);
            }
        }
    }
}

static void tls_for_current_thread(BOOL process_attach) {
    if (!g_tls || g_tls_index == TLS_OUT_OF_INDEXES) { printf("tls skip g_tls=%p idx=%lu\n", g_tls, (unsigned long)g_tls_index); return; }
    if (getenv("NOBLOCK")) return;
    if (((PVOID *)__readgsqword(0x58))[g_tls_index]) { printf("tls already set\n"); return; }
    SIZE_T raw = (SIZE_T)(g_tls->EndAddressOfRawData - g_tls->StartAddressOfRawData);
    SIZE_T total = raw + g_tls->SizeOfZeroFill;
    if (total < 0x10000) total = 0x10000;
    PVOID block = HeapAlloc(GetProcessHeap(), 0, total);
    if (!block) { printf("tls alloc failed %lu\n", GetLastError()); return; }
    if (raw) memcpy(block, (void *)g_tls->StartAddressOfRawData, raw);
    PVOID *slots = (PVOID *)__readgsqword(0x58);
    slots[g_tls_index] = block;
    if (getenv("NOCB")) return;
    if (g_tls->AddressOfCallBacks && (!process_attach || !g_callbacks_done)) {
        for (TLS_CB *cb = (TLS_CB *)g_tls->AddressOfCallBacks; *cb; cb++)
            (*cb)(g_base, process_attach ? DLL_PROCESS_ATTACH : DLL_THREAD_ATTACH, NULL);
    }
    if (process_attach) g_callbacks_done = TRUE;
}

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} MY_UNICODE_STRING;

typedef struct {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    MY_UNICODE_STRING FullDllName;
    MY_UNICODE_STRING BaseDllName;
} MY_LDR_ENTRY;

static int tls_index_used[64];

static int enumerate_module_tls(void) {
    for (int i = 0; i < 64; i++) tls_index_used[i] = 0;
    BYTE *peb = (BYTE *)__readgsqword(0x60);
    BYTE *ldr = *(BYTE **)(peb + 0x18);
    LIST_ENTRY *head = (LIST_ENTRY *)(ldr + 0x10);
    for (LIST_ENTRY *it = head->Flink; it != head; it = it->Flink) {
        MY_LDR_ENTRY *e = (MY_LDR_ENTRY *)((BYTE *)it - offsetof(MY_LDR_ENTRY, InLoadOrderLinks));
        if (!e->DllBase) continue;
        IMAGE_DOS_HEADER *dos = e->DllBase;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
        IMAGE_NT_HEADERS64 *nt = (void *)((BYTE *)e->DllBase + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) continue;
        IMAGE_DATA_DIRECTORY *td = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
        if (td->Size) {
            IMAGE_TLS_DIRECTORY64 *t = (void *)((BYTE *)e->DllBase + td->VirtualAddress);
            DWORD idx = t->AddressOfIndex ? *(DWORD *)t->AddressOfIndex : 0xFFFFFFFF;
            if (idx < 64) tls_index_used[idx] = 1;
        }
    }
    return 0;
}

static void init_tls_process(void) {
    if (!g_tls || getenv("NOTLS")) return;
    enumerate_module_tls();
    const char *slot = getenv("TLSIDX");
    DWORD chosen = 2;
    for (DWORD i = 2; i < 8; i++) {
        if (!tls_index_used[i]) { chosen = i; break; }
    }
    g_tls_index = slot ? (DWORD)atoi(slot) : chosen;
    *(DWORD *)g_tls->AddressOfIndex = g_tls_index;
    in_tls_init = 1;
    tls_for_current_thread(TRUE);
    in_tls_init = 0;
    g_tls_ready = TRUE;
}

typedef struct {
    LPTHREAD_START_ROUTINE fn;
    LPVOID arg;
} ThreadWrap;

static VOID WINAPI FlsClear(PVOID p) {
    (void)p;
    if (g_tls_ready && g_tls) ((PVOID *)__readgsqword(0x58))[g_tls_index] = NULL;
}

static void arm_slot_clear(void) {
    if (g_fls == FLS_OUT_OF_INDEXES) {
        
        
        static volatile LONG state;
        if (InterlockedCompareExchange(&state, 1, 0) == 0) {
            g_fls = FlsAlloc(FlsClear);
            InterlockedExchange(&state, 2);
        } else {
            while (state != 2) Sleep(0);
        }
    }
    if (g_fls != FLS_OUT_OF_INDEXES) FlsSetValue(g_fls, (PVOID)(ULONG_PTR)1);
}

static DWORD WINAPI ThreadStart(LPVOID p) {
    ThreadWrap *w = p;
    ThreadWrap copy = *w;
    HeapFree(GetProcessHeap(), 0, w);
    if (g_tls_ready) {
        tls_for_current_thread(FALSE);
        arm_slot_clear();
    }
    return copy.fn(copy.arg);
}

static HANDLE WINAPI ShimCreateThread(LPSECURITY_ATTRIBUTES sa, SIZE_T stack,
                                      LPTHREAD_START_ROUTINE fn, LPVOID arg,
                                      DWORD flags, LPDWORD id) {
    ThreadWrap *w = HeapAlloc(GetProcessHeap(), 0, sizeof(*w));
    if (!w) return real_CreateThread(sa, stack, fn, arg, flags, id);
    w->fn = fn;
    w->arg = arg;
    return real_CreateThread(sa, stack, ThreadStart, w, flags, id);
}

static void hook_create_thread(BYTE *base, IMAGE_DATA_DIRECTORY *dir) {
    if (!dir->Size) return;
    IMAGE_IMPORT_DESCRIPTOR *desc = (void *)(base + dir->VirtualAddress);
    for (; desc->Name; desc++) {
        const char *dll = (const char *)(base + desc->Name);
        if (!is_kernel_dll(dll)) continue;
        ULONGLONG *oft = (ULONGLONG *)(base + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk));
        ULONGLONG *iat = (ULONGLONG *)(base + desc->FirstThunk);
        for (; *oft; oft++, iat++) {
            if ((*oft) >> 63) continue;
            IMAGE_IMPORT_BY_NAME *name = (void *)(base + (DWORD)(*oft));
            if (strcmp((LPCSTR)name->Name, "CreateThread") == 0) {
                *iat = (ULONGLONG)ShimCreateThread;
            } else if (!getenv("NOEXITHOOK") && strcmp((LPCSTR)name->Name, "ExitProcess") == 0) {
                *iat = (ULONGLONG)ShimExitProcess;
            } else if (!getenv("NOEXITHOOK") && strcmp((LPCSTR)name->Name, "ExitThread") == 0) {
                *iat = (ULONGLONG)ShimExitThread;
            }
        }
    }
}

static void register_unwind(BYTE *base, IMAGE_DATA_DIRECTORY *dir) {
    if (!dir->Size) return;
    typedef BOOLEAN (WINAPI *fnAdd)(PRUNTIME_FUNCTION, DWORD, ULONGLONG);
    fnAdd add = (fnAdd)GetProcAddress(GetModuleHandleA("kernel32.dll"), "RtlAddFunctionTable");
    if (!add) add = (fnAdd)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlAddFunctionTable");
    if (!add) { printf("no RtlAddFunctionTable\n"); return; }
    if (!add((PRUNTIME_FUNCTION)(base + dir->VirtualAddress), dir->Size / sizeof(RUNTIME_FUNCTION), (ULONGLONG)base))
        printf("RtlAddFunctionTable failed %lu\n", GetLastError());
    else printf("unwind registered\n");
}

static DWORD WINAPI Runner(LPVOID p) {
    if (g_tls_ready) {
        tls_for_current_thread(FALSE);
    }
    ((void (*)(void))p)();
    return 0;
}

static WCHAR g_cmdline[2048];

static void set_payload_cmdline(int argc, char **argv) {
    int n = 0;
    n += MultiByteToWideChar(CP_ACP, 0, argv[1], -1, g_cmdline, 1000);
    if (n > 0) n--;
    for (int i = 2; i < argc; i++) {
        if (n < 1900) g_cmdline[n++] = L' ';
        n += MultiByteToWideChar(CP_ACP, 0, argv[i], -1, g_cmdline + n, 2000 - n) - 1;
    }
    g_cmdline[n] = 0;
    BYTE *peb = (BYTE *)__readgsqword(0x60);
    BYTE *pp = *(BYTE **)(peb + 0x20);
    MY_UNICODE_STRING *cl = (MY_UNICODE_STRING *)(pp + 0x70);
    cl->Buffer = g_cmdline;
    cl->Length = (USHORT)(n * sizeof(WCHAR));
    cl->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
}


static BYTE *fetch_url(const char *url, long *out_size) {
    char full[2048];
    if (strncmp(url, "http://", 7) != 0 && strncmp(url, "https://", 8) != 0) {
        snprintf(full, sizeof(full), "https://%s", url);
        url = full;
    }
    WCHAR wurl[2048];
    int wl = MultiByteToWideChar(CP_UTF8, 0, url, -1, wurl, 2048);
    if (wl <= 0) { printf("bad url\n"); return NULL; }
    WCHAR host[256], path[2048];
    URL_COMPONENTS uc;
    ZeroMemory(&uc, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host;
    uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 2048;
    if (!WinHttpCrackUrl(wurl, 0, 0, &uc)) { printf("bad url\n"); return NULL; }
    HINTERNET ses = WinHttpOpen(L"nyx-winmap/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!ses) { printf("winhttp open failed %lu\n", GetLastError()); return NULL; }
    DWORD policy = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
    WinHttpSetOption(ses, WINHTTP_OPTION_REDIRECT_POLICY, &policy, sizeof(policy));
    HINTERNET conn = WinHttpConnect(ses, host, uc.nPort, 0);
    if (!conn) { printf("connect failed %lu\n", GetLastError()); WinHttpCloseHandle(ses); return NULL; }
    DWORD flags = uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET req = WinHttpOpenRequest(conn, L"GET", path, NULL, WINHTTP_NO_REFERER,
                                       WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!req) { printf("request failed %lu\n", GetLastError()); WinHttpCloseHandle(conn); WinHttpCloseHandle(ses); return NULL; }
    BOOL ok = WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0)
              && WinHttpReceiveResponse(req, NULL);
    if (!ok) { printf("fetch failed %lu\n", GetLastError()); WinHttpCloseHandle(req); WinHttpCloseHandle(conn); WinHttpCloseHandle(ses); return NULL; }
    DWORD status = 0, sl = sizeof(status);
    WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &status, &sl, WINHTTP_NO_HEADER_INDEX);
    if (status != 200) { printf("http %lu\n", (unsigned long)status); WinHttpCloseHandle(req); WinHttpCloseHandle(conn); WinHttpCloseHandle(ses); return NULL; }
    size_t cap = 1 << 20, len = 0;
    BYTE *buf = malloc(cap);
    DWORD got = 0;
    for (;;) {
        if (cap - len < 65536) { cap *= 2; buf = realloc(buf, cap); }
        if (!WinHttpReadData(req, buf + len, (DWORD)(cap - len), &got)) { printf("read failed %lu\n", GetLastError()); free(buf); buf = NULL; break; }
        if (got == 0) break;
        len += got;
    }
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(conn);
    WinHttpCloseHandle(ses);
    if (buf) *out_size = (long)len;
    return buf;
}

int main(int argc, char **argv) {
    const char *payload = argc >= 2 ? argv[1] : getenv("MAP");
    if (!payload) payload = "-";
    int is_url = strncmp(payload, "http://", 7) == 0 || strncmp(payload, "https://", 8) == 0 ||
                 (strchr(payload, '.') && strchr(payload, '/') && strncmp(payload, "/", 1) != 0 &&
                  strncmp(payload, ".", 1) != 0 && strncmp(payload, "\\", 1) != 0);
    if (argc >= 2 && strcmp(payload, "-") != 0 && !is_url) set_payload_cmdline(argc, argv);
    if (is_url) {
        g_cmdline[0] = L'n'; g_cmdline[1] = L'y'; g_cmdline[2] = L'x'; g_cmdline[3] = 0;
        BYTE *peb = (BYTE *)__readgsqword(0x60);
        BYTE *pp = *(BYTE **)(peb + 0x20);
        MY_UNICODE_STRING *cl = (MY_UNICODE_STRING *)(pp + 0x70);
        cl->Buffer = g_cmdline;
        cl->Length = (USHORT)(3 * sizeof(WCHAR));
        cl->MaximumLength = (USHORT)(4 * sizeof(WCHAR));
    }
    real_CreateThread = (fnCreateThread)GetProcAddress(GetModuleHandleA("kernel32.dll"), "CreateThread");
    real_ExitProcess = (fnExit)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ExitProcess");
    real_ExitThread = (fnExit)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ExitThread");
    AddVectoredExceptionHandler(1, CrashHandler);
    long size = 0;
    BYTE *data = NULL;
    if (is_url) {
        data = fetch_url(payload, &size);
        if (!data) return 1;
    } else if (strcmp(payload, "-") == 0) {
        
        _setmode(_fileno(stdin), _O_BINARY);
        size_t cap = 1 << 20, len = 0, n;
        data = malloc(cap);
        while ((n = fread(data + len, 1, cap - len, stdin)) > 0) {
            len += n;
            if (len == cap) {
                cap *= 2;
                data = realloc(data, cap);
            }
        }
        size = (long)len;
    } else {
        FILE *f = fopen(payload, "rb");
        if (!f) { printf("open failed\n"); return 1; }
        fseek(f, 0, SEEK_END);
        size = ftell(f);
        fseek(f, 0, SEEK_SET);
        data = malloc(size);
        fread(data, 1, size, f);
        fclose(f);
    }
    printf("image bytes: %ld\n", size);
    IMAGE_DOS_HEADER *dos = (void *)data;
    IMAGE_NT_HEADERS64 *nt = (void *)(data + dos->e_lfanew);
    BYTE *base = VirtualAlloc((PVOID)(ULONG_PTR)nt->OptionalHeader.ImageBase, nt->OptionalHeader.SizeOfImage,
                              MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!base)
        base = VirtualAlloc(NULL, nt->OptionalHeader.SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!base) { printf("alloc failed\n"); return 1; }
    memcpy(base, data, nt->OptionalHeader.SizeOfHeaders);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (sec[i].SizeOfRawData)
            memcpy(base + sec[i].VirtualAddress, data + sec[i].PointerToRawData, sec[i].SizeOfRawData);
    g_base = base;
    ULONGLONG delta = (ULONGLONG)base - nt->OptionalHeader.ImageBase;
    apply_relocs(base, &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC], delta);
    fix_imports(base, &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]);
    if (!getenv("SKIPHOOK"))
        hook_create_thread(base, &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT]);
    if (!getenv("SKIPUNWIND"))
        register_unwind(base, &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION]);
    g_tls = (IMAGE_TLS_DIRECTORY64 *)(base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
    if (!nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size) g_tls = NULL;
    init_tls_process();
    printf("base=%p delta=%lld tls=%p index=%lu entry=%p\n", base, (long long)delta, g_tls, g_tls_index,
           base + nt->OptionalHeader.AddressOfEntryPoint);
    fflush(stdout);
    void (*entry)(void) = (void (*)(void))(base + nt->OptionalHeader.AddressOfEntryPoint);
    if (getenv("DIRECT")) {
        tls_for_current_thread(FALSE);
        entry();
        printf("direct returned\n");
        return 0;
    }
    HANDLE t = real_CreateThread(NULL, 0, Runner, entry, 0, NULL);
    printf("thread=%p err=%lu\n", t, GetLastError());
    fflush(stdout);
    WaitForSingleObject(t, getenv("WAITMS") ? (DWORD)atoi(getenv("WAITMS")) : INFINITE);
    clear_my_slot();
    printf("end\n");
    return 0;
}
