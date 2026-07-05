#define DIRECTINPUT_VERSION 0x0800
#define DirectInput8Create DirectInput8Create_SystemDeclaration
#define DllCanUnloadNow DllCanUnloadNow_SystemDeclaration
#define DllGetClassObject DllGetClassObject_SystemDeclaration
#include <windows.h>
#include <dinput.h>
#undef DirectInput8Create
#undef DllCanUnloadNow
#undef DllGetClassObject
#include <atomic>
#include <cstdarg>
#include <cstdio>
#ifndef DIDFT_OPTIONAL
#define DIDFT_OPTIONAL 0x80000000u
#endif

static HMODULE g_real;
static HWND g_cooperative_window;
static HMODULE g_self;
using DirectInput8CreateFn = HRESULT (WINAPI *)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);
extern "C" IMAGE_DOS_HEADER __ImageBase;

static void log_line(const char *fmt, ...) {
    char text[2048];
    va_list args;
    va_start(args, fmt);
    _vsnprintf_s(text, sizeof(text), _TRUNCATE, fmt, args);
    va_end(args);

    char path[MAX_PATH];
    GetModuleFileNameA((HMODULE)&__ImageBase, path, MAX_PATH);
    char *slash = strrchr(path, '\\');
    if (slash) strcpy_s(slash + 1, MAX_PATH - (slash + 1 - path), "dinput8-trace.log");
    HANDLE file = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    DWORD guard_hits=0;
    DWORD guard_index=0;
    void *guard_list=nullptr;
    HMODULE jvs=GetModuleHandleA("JVSEmuSW.dll");
    if(jvs) {
        guard_hits=*reinterpret_cast<volatile DWORD*>(reinterpret_cast<char*>(jvs)+0x1E5E0);
        guard_index=*reinterpret_cast<volatile DWORD*>(reinterpret_cast<char*>(jvs)+0x1E5E4);
        guard_list=*reinterpret_cast<void* volatile*>(reinterpret_cast<char*>(jvs)+0x1E5E8);
    }
    char line[2300];
    int n = _snprintf_s(line, sizeof(line), _TRUNCATE,
        "%02u:%02u:%02u.%03u [tid %lu] [guardHits=%lu index=%lu list=%p] %s\r\n", st.wHour, st.wMinute,
        st.wSecond, st.wMilliseconds, GetCurrentThreadId(), guard_hits, guard_index, guard_list, text);
    DWORD written;
    WriteFile(file, line, n, &written, nullptr);
    CloseHandle(file);
}

static void hasp_log_line(const char *fmt, ...) {
    char text[2048];
    va_list args;
    va_start(args, fmt);
    _vsnprintf_s(text, sizeof(text), _TRUNCATE, fmt, args);
    va_end(args);

    char path[MAX_PATH];
    GetModuleFileNameA(g_self, path, MAX_PATH);
    char *slash = strrchr(path, '\\');
    if (slash) strcpy_s(slash + 1, MAX_PATH - (slash + 1 - path), "hasp-trace.log");
    HANDLE file = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    char line[2300];
    int n = _snprintf_s(line, sizeof(line), _TRUNCATE,
        "%02u:%02u:%02u.%03u [pid %lu tid %lu] %s\r\n", st.wHour, st.wMinute,
        st.wSecond, st.wMilliseconds, GetCurrentProcessId(), GetCurrentThreadId(), text);
    DWORD written;
    WriteFile(file, line, n, &written, nullptr);
    CloseHandle(file);
}

static void hasp_hex(const char *operation, const void *buffer, unsigned long length) {
    char out[3 * 64 + 1]{};
    unsigned long shown = length < 64 ? length : 64;
    if (!buffer) {
        hasp_log_line("%s data=<null> length=%lu", operation, length);
        return;
    }
    __try {
        auto bytes = static_cast<const unsigned char *>(buffer);
        for (unsigned long i = 0; i < shown; ++i)
            _snprintf_s(out + i * 3, sizeof(out) - i * 3, _TRUNCATE, "%02X%s", bytes[i], i + 1 == shown ? "" : " ");
        hasp_log_line("%s data[%lu/%lu]=%s%s", operation, shown, length, out,
                      shown < length ? " ..." : "");
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        hasp_log_line("%s data=<unreadable %p> length=%lu exception=%08lX",
                      operation, buffer, length, GetExceptionCode());
    }
}

using HaspStatus = unsigned long;
using HaspHandle = unsigned long;
using HaspFileId = unsigned long;
using HaspSize = unsigned long;
using HaspFeature = unsigned long;

static HMODULE g_jvs;
static HaspStatus (WINAPI *g_jvs_noop)();
static HaspStatus (WINAPI *g_jvs_login)(HaspFeature, const char *, HaspHandle *);
static HaspStatus (WINAPI *g_jvs_logout)(HaspHandle);
static HaspStatus (WINAPI *g_jvs_read)(HaspHandle, HaspFileId, HaspSize, HaspSize, void *);
static HaspStatus (WINAPI *g_jvs_write)(HaspHandle, HaspFileId, HaspSize, HaspSize, const void *);

static HaspStatus WINAPI trace_hasp_decrypt(HaspHandle handle, HaspSize length, void *buffer) {
    hasp_hex("hasp_decrypt before", buffer, length);
    HaspStatus status = g_jvs_noop();
    hasp_hex("hasp_decrypt after", buffer, length);
    hasp_log_line("hasp_decrypt(handle=%08lX length=%lu buffer=%p) => %lu", handle, length, buffer, status);
    return status;
}

static HaspStatus WINAPI trace_hasp_encrypt(HaspHandle handle, HaspSize length, void *buffer) {
    hasp_hex("hasp_encrypt before", buffer, length);
    HaspStatus status = g_jvs_noop();
    hasp_hex("hasp_encrypt after", buffer, length);
    hasp_log_line("hasp_encrypt(handle=%08lX length=%lu buffer=%p) => %lu", handle, length, buffer, status);
    return status;
}

static HaspStatus WINAPI trace_hasp_get_size(HaspHandle handle, HaspFileId file, HaspSize *size) {
    HaspSize before = size ? *size : 0;
    HaspStatus status = g_jvs_noop();
    HaspSize after = size ? *size : 0;
    hasp_log_line("hasp_get_size(handle=%08lX file=%lu size=%p before=%lu after=%lu) => %lu",
                  handle, file, size, before, after, status);
    return status;
}

static HaspStatus WINAPI trace_hasp_login(HaspFeature feature, const char *vendor, HaspHandle *handle) {
    hasp_log_line("hasp_login(feature=%lu vendor=%p handleOut=%p)", feature, vendor, handle);
    HaspStatus status = g_jvs_login(feature, vendor, handle);
    hasp_log_line("hasp_login => status=%lu handle=%08lX", status, handle ? *handle : 0);
    return status;
}

static HaspStatus WINAPI trace_hasp_logout(HaspHandle handle) {
    HaspStatus status = g_jvs_logout(handle);
    hasp_log_line("hasp_logout(handle=%08lX) => %lu", handle, status);
    return status;
}

static HaspStatus WINAPI trace_hasp_read(HaspHandle handle, HaspFileId file, HaspSize offset,
                                         HaspSize length, void *buffer) {
    HaspStatus status = g_jvs_read(handle, file, offset, length, buffer);
    hasp_log_line("hasp_read(handle=%08lX file=%lu offset=%lu length=%lu buffer=%p) => %lu",
                  handle, file, offset, length, buffer, status);
    if (!status) hasp_hex("hasp_read", buffer, length);
    return status;
}

static HaspStatus WINAPI trace_hasp_write(HaspHandle handle, HaspFileId file, HaspSize offset,
                                          HaspSize length, const void *buffer) {
    hasp_log_line("hasp_write(handle=%08lX file=%lu offset=%lu length=%lu buffer=%p)",
                  handle, file, offset, length, buffer);
    hasp_hex("hasp_write", buffer, length);
    HaspStatus status = g_jvs_write(handle, file, offset, length, buffer);
    hasp_log_line("hasp_write => %lu", status);
    return status;
}

static bool write_absolute_jump(void *entry, const void *destination) {
    // mov rax, destination; jmp rax
    unsigned char jump[12] = {0x48, 0xB8};
    memcpy(jump + 2, &destination, sizeof(destination));
    jump[10] = 0xFF;
    jump[11] = 0xE0;
    DWORD oldProtect;
    if (!VirtualProtect(entry, sizeof(jump), PAGE_EXECUTE_READWRITE, &oldProtect)) return false;
    memcpy(entry, jump, sizeof(jump));
    FlushInstructionCache(GetCurrentProcess(), entry, sizeof(jump));
    DWORD ignored;
    VirtualProtect(entry, sizeof(jump), oldProtect, &ignored);
    return true;
}

static bool absolute_jump_matches(const void *entry, const void *destination) {
    unsigned char expected[12] = {0x48, 0xB8};
    memcpy(expected + 2, &destination, sizeof(destination));
    expected[10] = 0xFF;
    expected[11] = 0xE0;
    return !memcmp(entry, expected, sizeof(expected));
}

static bool jvs_version_matches(HMODULE module) {
    auto base = reinterpret_cast<const unsigned char *>(module);
    const unsigned char noop[]   = {0x33, 0xC0, 0xC3};
    const unsigned char logout[] = {0xC7, 0x05};
    const unsigned char login[]  = {0x40, 0x53, 0x48, 0x83, 0xEC, 0x20};
    const unsigned char read[]   = {0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0x4C, 0x24, 0x50};
    const unsigned char write[]  = {0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0x54, 0x24, 0x50};
    return !memcmp(base + 0x3D60, noop, sizeof(noop)) &&
           !memcmp(base + 0x9850, logout, sizeof(logout)) &&
           !memcmp(base + 0x9860, login, sizeof(login)) &&
           !memcmp(base + 0x98A0, read, sizeof(read)) &&
           !memcmp(base + 0x98D0, write, sizeof(write));
}

static DWORD WINAPI install_hasp_trace(void *) {
    HMODULE hasp = nullptr;
    for (unsigned i = 0; i < 300 && !(g_jvs && hasp); ++i) {
        g_jvs = GetModuleHandleA("JVSEmuSW.dll");
        hasp = GetModuleHandleA("hasp_windows_x64_100610.dll");
        if (!(g_jvs && hasp)) Sleep(10);
    }
    if (!(g_jvs && hasp)) {
        hasp_log_line("HASP trace not installed: modules did not load");
        return 0;
    }
    if (!jvs_version_matches(g_jvs)) {
        hasp_log_line("HASP trace not installed: unsupported JVSEmuSW.dll module=%p", g_jvs);
        return 0;
    }

    auto base = reinterpret_cast<unsigned char *>(g_jvs);
    g_jvs_noop = reinterpret_cast<decltype(g_jvs_noop)>(base + 0x3D60);
    g_jvs_logout = reinterpret_cast<decltype(g_jvs_logout)>(base + 0x9850);
    g_jvs_login = reinterpret_cast<decltype(g_jvs_login)>(base + 0x9860);
    g_jvs_read = reinterpret_cast<decltype(g_jvs_read)>(base + 0x98A0);
    g_jvs_write = reinterpret_cast<decltype(g_jvs_write)>(base + 0x98D0);

    struct Hook { WORD ordinal; const char *name; const void *replacement; } hooks[] = {
        {2,  "hasp_decrypt",  reinterpret_cast<const void *>(&trace_hasp_decrypt)},
        {3,  "hasp_encrypt",  reinterpret_cast<const void *>(&trace_hasp_encrypt)},
        {7,  "hasp_get_size", reinterpret_cast<const void *>(&trace_hasp_get_size)},
        {13, "hasp_login",    reinterpret_cast<const void *>(&trace_hasp_login)},
        {14, "hasp_logout",   reinterpret_cast<const void *>(&trace_hasp_logout)},
        {15, "hasp_read",     reinterpret_cast<const void *>(&trace_hasp_read)},
        {17, "hasp_write",    reinterpret_cast<const void *>(&trace_hasp_write)},
    };

    // JVSEmuSW may install its own jumps just after dinput8 is loaded. Reassert
    // this outer logging layer briefly so our jumps are the final ones present.
    for (unsigned pass = 0; pass < 200; ++pass) {
        for (const auto &hook : hooks) {
            void *entry = reinterpret_cast<void *>(GetProcAddress(hasp, MAKEINTRESOURCEA(hook.ordinal)));
            if (entry && !absolute_jump_matches(entry, hook.replacement))
                write_absolute_jump(entry, hook.replacement);
        }
        Sleep(10);
    }
    hasp_log_line("HASP trace installed: hasp=%p JVSEmuSW=%p (7 exports)", hasp, g_jvs);
    return 0;
}

static const char *guid_text(REFGUID g) {
    static thread_local char out[64];
    _snprintf_s(out, sizeof(out), _TRUNCATE,
        "{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        g.Data1, g.Data2, g.Data3, g.Data4[0], g.Data4[1], g.Data4[2],
        g.Data4[3], g.Data4[4], g.Data4[5], g.Data4[6], g.Data4[7]);
    return out;
}

static DIDATAFORMAT joystick2_format(DIOBJECTDATAFORMAT (&o)[164]) {
    const GUID *axis_guids[8]={&GUID_XAxis,&GUID_YAxis,&GUID_ZAxis,&GUID_RxAxis,&GUID_RyAxis,&GUID_RzAxis,&GUID_Slider,&GUID_Slider};
    const DWORD axis_offsets[8]={DIJOFS_X,DIJOFS_Y,DIJOFS_Z,DIJOFS_RX,DIJOFS_RY,DIJOFS_RZ,DIJOFS_SLIDER(0),DIJOFS_SLIDER(1)};
    const DWORD velocity_offsets[8]={FIELD_OFFSET(DIJOYSTATE2,lVX),FIELD_OFFSET(DIJOYSTATE2,lVY),FIELD_OFFSET(DIJOYSTATE2,lVZ),FIELD_OFFSET(DIJOYSTATE2,lVRx),FIELD_OFFSET(DIJOYSTATE2,lVRy),FIELD_OFFSET(DIJOYSTATE2,lVRz),DIJOFS_SLIDER(0),DIJOFS_SLIDER(1)};
    const DWORD accel_offsets[8]={FIELD_OFFSET(DIJOYSTATE2,lAX),FIELD_OFFSET(DIJOYSTATE2,lAY),FIELD_OFFSET(DIJOYSTATE2,lAZ),FIELD_OFFSET(DIJOYSTATE2,lARx),FIELD_OFFSET(DIJOYSTATE2,lARy),FIELD_OFFSET(DIJOYSTATE2,lARz),DIJOFS_SLIDER(0),DIJOFS_SLIDER(1)};
    const DWORD force_offsets[8]={FIELD_OFFSET(DIJOYSTATE2,lFX),FIELD_OFFSET(DIJOYSTATE2,lFY),FIELD_OFFSET(DIJOYSTATE2,lFZ),FIELD_OFFSET(DIJOYSTATE2,lFRx),FIELD_OFFSET(DIJOYSTATE2,lFRy),FIELD_OFFSET(DIJOYSTATE2,lFRz),DIJOFS_SLIDER(0),DIJOFS_SLIDER(1)};
    unsigned n=0;
    const DWORD object_type=DIDFT_OPTIONAL|DIDFT_AXIS|DIDFT_ANYINSTANCE;
    for(unsigned i=0;i<8;i++) o[n++]={axis_guids[i],axis_offsets[i],object_type,DIDOI_ASPECTPOSITION};
    for(unsigned i=0;i<4;i++) o[n++]={&GUID_POV,DIJOFS_POV(i),DWORD(DIDFT_OPTIONAL|DIDFT_POV|DIDFT_ANYINSTANCE),0};
    for(unsigned i=0;i<128;i++) o[n++]={nullptr,DIJOFS_BUTTON(i),DWORD(DIDFT_OPTIONAL|DIDFT_BUTTON|DIDFT_ANYINSTANCE),0};
    for(unsigned i=0;i<8;i++) o[n++]={axis_guids[i],velocity_offsets[i],object_type,DIDOI_ASPECTVELOCITY};
    for(unsigned i=0;i<8;i++) o[n++]={axis_guids[i],accel_offsets[i],object_type,DIDOI_ASPECTACCEL};
    for(unsigned i=0;i<8;i++) o[n++]={axis_guids[i],force_offsets[i],object_type,DIDOI_ASPECTFORCE};
    return {sizeof(DIDATAFORMAT),sizeof(DIOBJECTDATAFORMAT),DIDF_ABSAXIS,sizeof(DIJOYSTATE2),n,o};
}

static bool link_jconfig_device(IDirectInputDevice8W *device) {
    HMODULE jvs=GetModuleHandleA("JVSEmuSW.dll");
    if(!jvs) return false;
    auto base=reinterpret_cast<char*>(jvs);
    auto context=*reinterpret_cast<char* volatile*>(base+0x1E5F0);
    if(!context) { log_line("List injection skipped: no captured JConfig context"); return false; }
    auto head=*reinterpret_cast<void***>(context+0x4A0);
    auto size=reinterpret_cast<volatile size_t*>(context+0x4A8);
    if(!head) { log_line("List injection skipped: null list head context=%p",context); return false; }
    if(*size) { log_line("List injection skipped: list already has %llu entries",(unsigned long long)*size); return false; }
    struct Node { Node *next; Node *prev; IDirectInputDevice8W *device; };
    auto node=static_cast<Node*>(HeapAlloc(GetProcessHeap(),HEAP_ZERO_MEMORY,sizeof(Node)));
    if(!node) return false;
    auto sentinel=reinterpret_cast<Node*>(head);
    node->next=sentinel;
    node->prev=sentinel->prev;
    node->device=device;
    node->prev->next=node;
    sentinel->prev=node;
    MemoryBarrier();
    *size=1;
    log_line("Injected HOTAS into JConfig list context=%p head=%p node=%p device=%p size=%llu",context,head,node,device,(unsigned long long)*size);
    return true;
}

class DeviceA final : public IDirectInputDevice8A {
    IDirectInputDevice8A *real_;
    std::atomic<ULONG> refs_{1};
    unsigned long state_hash_{};
public:
    explicit DeviceA(IDirectInputDevice8A *p) : real_(p) { log_line("Device wrapper created %p", p); }
    ~DeviceA() { log_line("Device wrapper destroyed %p", real_); real_->Release(); }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **out) override {
        if (!out) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_IDirectInputDevice8A) { *out = this; AddRef(); return S_OK; }
        HRESULT hr = real_->QueryInterface(riid, out);
        log_line("Device::QueryInterface iid=%s hr=%08lX", guid_text(riid), hr);
        return hr;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG n = --refs_; if (!n) delete this; return n; }
    HRESULT STDMETHODCALLTYPE GetCapabilities(LPDIDEVCAPS a) override { HRESULT h=real_->GetCapabilities(a); log_line("GetCapabilities hr=%08lX axes=%lu buttons=%lu povs=%lu",h,a?a->dwAxes:0,a?a->dwButtons:0,a?a->dwPOVs:0); return h; }
    HRESULT STDMETHODCALLTYPE EnumObjects(LPDIENUMDEVICEOBJECTSCALLBACKA a,LPVOID b,DWORD c) override { HRESULT h=real_->EnumObjects(a,b,c); log_line("EnumObjects flags=%08lX hr=%08lX",c,h); return h; }
    HRESULT STDMETHODCALLTYPE GetProperty(REFGUID a,LPDIPROPHEADER b) override { HRESULT h=real_->GetProperty(a,b); log_line("GetProperty guid=%s how=%lu obj=%lu hr=%08lX",guid_text(a),b?b->dwHow:0,b?b->dwObj:0,h); return h; }
    HRESULT STDMETHODCALLTYPE SetProperty(REFGUID a,LPCDIPROPHEADER b) override { HRESULT h=real_->SetProperty(a,b); log_line("SetProperty guid=%s how=%lu obj=%lu hr=%08lX",guid_text(a),b?b->dwHow:0,b?b->dwObj:0,h); return h; }
    HRESULT STDMETHODCALLTYPE Acquire() override { HRESULT h=real_->Acquire(); log_line("Acquire hr=%08lX",h); return h; }
    HRESULT STDMETHODCALLTYPE Unacquire() override { HRESULT h=real_->Unacquire(); log_line("Unacquire hr=%08lX",h); return h; }
    HRESULT STDMETHODCALLTYPE GetDeviceState(DWORD n,LPVOID p) override { HRESULT h=real_->GetDeviceState(n,p); unsigned long x=2166136261u; if(SUCCEEDED(h)&&p) for(DWORD i=0;i<n;i++) x=(x^static_cast<unsigned char*>(p)[i])*16777619u; if(FAILED(h)||x!=state_hash_){state_hash_=x;log_line("GetDeviceStateA bytes=%lu hr=%08lX hash=%08lX",n,h,x);} return h; }
    HRESULT STDMETHODCALLTYPE GetDeviceData(DWORD a,LPDIDEVICEOBJECTDATA b,LPDWORD c,DWORD d) override { HRESULT h=real_->GetDeviceData(a,b,c,d); log_line("GetDeviceData objSize=%lu count=%lu flags=%08lX hr=%08lX",a,c?*c:0,d,h); return h; }
    HRESULT STDMETHODCALLTYPE SetDataFormat(LPCDIDATAFORMAT a) override { HRESULT h=real_->SetDataFormat(a); log_line("SetDataFormat size=%lu dataSize=%lu objects=%lu flags=%08lX hr=%08lX",a?a->dwSize:0,a?a->dwDataSize:0,a?a->dwNumObjs:0,a?a->dwFlags:0,h); return h; }
    HRESULT STDMETHODCALLTYPE SetEventNotification(HANDLE a) override { HRESULT h=real_->SetEventNotification(a); log_line("SetEventNotification handle=%p hr=%08lX",a,h); return h; }
    HRESULT STDMETHODCALLTYPE SetCooperativeLevel(HWND a,DWORD b) override { g_cooperative_window=a; HRESULT h=real_->SetCooperativeLevel(a,b); log_line("SetCooperativeLevel hwnd=%p flags=%08lX hr=%08lX",a,b,h); return h; }
    HRESULT STDMETHODCALLTYPE GetObjectInfo(LPDIDEVICEOBJECTINSTANCEA a,DWORD b,DWORD c) override { return real_->GetObjectInfo(a,b,c); }
    HRESULT STDMETHODCALLTYPE GetDeviceInfo(LPDIDEVICEINSTANCEA a) override { HRESULT h=real_->GetDeviceInfo(a); log_line("GetDeviceInfo product='%s' instance='%s' hr=%08lX",a?a->tszProductName:"",a?a->tszInstanceName:"",h); return h; }
    HRESULT STDMETHODCALLTYPE RunControlPanel(HWND a,DWORD b) override { return real_->RunControlPanel(a,b); }
    HRESULT STDMETHODCALLTYPE Initialize(HINSTANCE a,DWORD b,REFGUID c) override { return real_->Initialize(a,b,c); }
    HRESULT STDMETHODCALLTYPE CreateEffect(REFGUID a,LPCDIEFFECT b,LPDIRECTINPUTEFFECT *c,LPUNKNOWN d) override { return real_->CreateEffect(a,b,c,d); }
    HRESULT STDMETHODCALLTYPE EnumEffects(LPDIENUMEFFECTSCALLBACKA a,LPVOID b,DWORD c) override { return real_->EnumEffects(a,b,c); }
    HRESULT STDMETHODCALLTYPE GetEffectInfo(LPDIEFFECTINFOA a,REFGUID b) override { return real_->GetEffectInfo(a,b); }
    HRESULT STDMETHODCALLTYPE GetForceFeedbackState(LPDWORD a) override { return real_->GetForceFeedbackState(a); }
    HRESULT STDMETHODCALLTYPE SendForceFeedbackCommand(DWORD a) override { return real_->SendForceFeedbackCommand(a); }
    HRESULT STDMETHODCALLTYPE EnumCreatedEffectObjects(LPDIENUMCREATEDEFFECTOBJECTSCALLBACK a,LPVOID b,DWORD c) override { return real_->EnumCreatedEffectObjects(a,b,c); }
    HRESULT STDMETHODCALLTYPE Escape(LPDIEFFESCAPE a) override { return real_->Escape(a); }
    HRESULT STDMETHODCALLTYPE Poll() override { HRESULT h=real_->Poll(); log_line("Poll hr=%08lX",h); return h; }
    HRESULT STDMETHODCALLTYPE SendDeviceData(DWORD a,LPCDIDEVICEOBJECTDATA b,LPDWORD c,DWORD d) override { return real_->SendDeviceData(a,b,c,d); }
    HRESULT STDMETHODCALLTYPE EnumEffectsInFile(LPCSTR a,LPDIENUMEFFECTSINFILECALLBACK b,LPVOID c,DWORD d) override { return real_->EnumEffectsInFile(a,b,c,d); }
    HRESULT STDMETHODCALLTYPE WriteEffectToFile(LPCSTR a,DWORD b,LPDIFILEEFFECT c,DWORD d) override { return real_->WriteEffectToFile(a,b,c,d); }
    HRESULT STDMETHODCALLTYPE BuildActionMap(LPDIACTIONFORMATA a,LPCSTR b,DWORD c) override { return real_->BuildActionMap(a,b,c); }
    HRESULT STDMETHODCALLTYPE SetActionMap(LPDIACTIONFORMATA a,LPCSTR b,DWORD c) override { return real_->SetActionMap(a,b,c); }
    HRESULT STDMETHODCALLTYPE GetImageInfo(LPDIDEVICEIMAGEINFOHEADERA a) override { return real_->GetImageInfo(a); }
};

class DeviceW final : public IDirectInputDevice8W {
    IDirectInputDevice8W *real_;
    std::atomic<ULONG> refs_{1};
    unsigned long state_hash_{};
public:
    explicit DeviceW(IDirectInputDevice8W *p) : real_(p) { log_line("DeviceW wrapper created %p",p); }
    ~DeviceW(){ log_line("DeviceW wrapper destroyed %p",real_); real_->Release(); }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID i,void **o) override { if(!o)return E_POINTER; if(i==IID_IUnknown||i==IID_IDirectInputDevice8W){*o=this;AddRef();return S_OK;} HRESULT h=real_->QueryInterface(i,o);log_line("DeviceW::QueryInterface iid=%s hr=%08lX",guid_text(i),h);return h; }
    ULONG STDMETHODCALLTYPE AddRef() override{return ++refs_;}
    ULONG STDMETHODCALLTYPE Release() override{ULONG n=--refs_;if(!n)delete this;return n;}
    HRESULT STDMETHODCALLTYPE GetCapabilities(LPDIDEVCAPS a) override{HRESULT h=real_->GetCapabilities(a);log_line("GetCapabilitiesW hr=%08lX axes=%lu buttons=%lu povs=%lu",h,a?a->dwAxes:0,a?a->dwButtons:0,a?a->dwPOVs:0);return h;}
    HRESULT STDMETHODCALLTYPE EnumObjects(LPDIENUMDEVICEOBJECTSCALLBACKW a,LPVOID b,DWORD c) override{return real_->EnumObjects(a,b,c);}
    HRESULT STDMETHODCALLTYPE GetProperty(REFGUID a,LPDIPROPHEADER b) override{return real_->GetProperty(a,b);}
    HRESULT STDMETHODCALLTYPE SetProperty(REFGUID a,LPCDIPROPHEADER b) override{HRESULT h=real_->SetProperty(a,b);log_line("SetPropertyW guid=%s how=%lu obj=%lu hr=%08lX",guid_text(a),b?b->dwHow:0,b?b->dwObj:0,h);return h;}
    HRESULT STDMETHODCALLTYPE Acquire() override{HRESULT h=real_->Acquire();log_line("AcquireW hr=%08lX",h);return h;}
    HRESULT STDMETHODCALLTYPE Unacquire() override{HRESULT h=real_->Unacquire();log_line("UnacquireW hr=%08lX",h);return h;}
    HRESULT STDMETHODCALLTYPE GetDeviceState(DWORD n,LPVOID p) override{HRESULT h=real_->GetDeviceState(n,p);unsigned long x=2166136261u;if(SUCCEEDED(h)&&p)for(DWORD i=0;i<n;i++)x=(x^static_cast<unsigned char*>(p)[i])*16777619u;if(FAILED(h)||x!=state_hash_){state_hash_=x;if(SUCCEEDED(h)&&p&&n>=sizeof(DIJOYSTATE2)){auto*j=static_cast<DIJOYSTATE2*>(p);log_line("GetDeviceStateW bytes=%lu hr=%08lX hash=%08lX axes=%ld,%ld,%ld,%ld,%ld,%ld sliders=%ld,%ld pov=%lu buttons=%02X,%02X,%02X,%02X",n,h,x,j->lX,j->lY,j->lZ,j->lRx,j->lRy,j->lRz,j->rglSlider[0],j->rglSlider[1],j->rgdwPOV[0],j->rgbButtons[0],j->rgbButtons[1],j->rgbButtons[2],j->rgbButtons[3]);}else log_line("GetDeviceStateW bytes=%lu hr=%08lX hash=%08lX",n,h,x);}return h;}
    HRESULT STDMETHODCALLTYPE GetDeviceData(DWORD a,LPDIDEVICEOBJECTDATA b,LPDWORD c,DWORD d) override{return real_->GetDeviceData(a,b,c,d);}
    HRESULT STDMETHODCALLTYPE SetDataFormat(LPCDIDATAFORMAT a) override{HRESULT h=real_->SetDataFormat(a);log_line("SetDataFormatW dataSize=%lu objects=%lu flags=%08lX hr=%08lX",a?a->dwDataSize:0,a?a->dwNumObjs:0,a?a->dwFlags:0,h);return h;}
    HRESULT STDMETHODCALLTYPE SetEventNotification(HANDLE a) override{return real_->SetEventNotification(a);}
    HRESULT STDMETHODCALLTYPE SetCooperativeLevel(HWND a,DWORD b) override{HRESULT h=real_->SetCooperativeLevel(a,b);log_line("SetCooperativeLevelW hwnd=%p flags=%08lX hr=%08lX",a,b,h);return h;}
    HRESULT STDMETHODCALLTYPE GetObjectInfo(LPDIDEVICEOBJECTINSTANCEW a,DWORD b,DWORD c) override{return real_->GetObjectInfo(a,b,c);}
    HRESULT STDMETHODCALLTYPE GetDeviceInfo(LPDIDEVICEINSTANCEW a) override{HRESULT h=real_->GetDeviceInfo(a);log_line("GetDeviceInfoW hr=%08lX",h);return h;}
    HRESULT STDMETHODCALLTYPE RunControlPanel(HWND a,DWORD b) override{return real_->RunControlPanel(a,b);}
    HRESULT STDMETHODCALLTYPE Initialize(HINSTANCE a,DWORD b,REFGUID c) override{return real_->Initialize(a,b,c);}
    HRESULT STDMETHODCALLTYPE CreateEffect(REFGUID a,LPCDIEFFECT b,LPDIRECTINPUTEFFECT*c,LPUNKNOWN d) override{return real_->CreateEffect(a,b,c,d);}
    HRESULT STDMETHODCALLTYPE EnumEffects(LPDIENUMEFFECTSCALLBACKW a,LPVOID b,DWORD c) override{return real_->EnumEffects(a,b,c);}
    HRESULT STDMETHODCALLTYPE GetEffectInfo(LPDIEFFECTINFOW a,REFGUID b) override{return real_->GetEffectInfo(a,b);}
    HRESULT STDMETHODCALLTYPE GetForceFeedbackState(LPDWORD a) override{return real_->GetForceFeedbackState(a);}
    HRESULT STDMETHODCALLTYPE SendForceFeedbackCommand(DWORD a) override{return real_->SendForceFeedbackCommand(a);}
    HRESULT STDMETHODCALLTYPE EnumCreatedEffectObjects(LPDIENUMCREATEDEFFECTOBJECTSCALLBACK a,LPVOID b,DWORD c) override{return real_->EnumCreatedEffectObjects(a,b,c);}
    HRESULT STDMETHODCALLTYPE Escape(LPDIEFFESCAPE a) override{return real_->Escape(a);}
    HRESULT STDMETHODCALLTYPE Poll() override{HRESULT h=real_->Poll();if(FAILED(h))log_line("PollW hr=%08lX",h);return h;}
    HRESULT STDMETHODCALLTYPE SendDeviceData(DWORD a,LPCDIDEVICEOBJECTDATA b,LPDWORD c,DWORD d) override{return real_->SendDeviceData(a,b,c,d);}
    HRESULT STDMETHODCALLTYPE EnumEffectsInFile(LPCWSTR a,LPDIENUMEFFECTSINFILECALLBACK b,LPVOID c,DWORD d) override{return real_->EnumEffectsInFile(a,b,c,d);}
    HRESULT STDMETHODCALLTYPE WriteEffectToFile(LPCWSTR a,DWORD b,LPDIFILEEFFECT c,DWORD d) override{return real_->WriteEffectToFile(a,b,c,d);}
    HRESULT STDMETHODCALLTYPE BuildActionMap(LPDIACTIONFORMATW a,LPCWSTR b,DWORD c) override{return real_->BuildActionMap(a,b,c);}
    HRESULT STDMETHODCALLTYPE SetActionMap(LPDIACTIONFORMATW a,LPCWSTR b,DWORD c) override{return real_->SetActionMap(a,b,c);}
    HRESULT STDMETHODCALLTYPE GetImageInfo(LPDIDEVICEIMAGEINFOHEADERW a) override{return real_->GetImageInfo(a);}
};

struct EnumContextA { LPDIENUMDEVICESCALLBACKA callback; LPVOID context; };
static BOOL CALLBACK enum_cb_a(LPCDIDEVICEINSTANCEA d, LPVOID opaque) {
    auto *ctx = static_cast<EnumContextA *>(opaque);
    log_line("EnumDevices item product='%s' instance='%s' productGuid=%s instanceGuid=%s type=%08lX",
             d->tszProductName, d->tszInstanceName, guid_text(d->guidProduct),
             guid_text(d->guidInstance), d->dwDevType);
    return ctx->callback(d, ctx->context);
}

class InputA final : public IDirectInput8A {
    IDirectInput8A *real_;
    std::atomic<ULONG> refs_{1};
public:
    explicit InputA(IDirectInput8A *p) : real_(p) { log_line("IDirectInput8A wrapper created %p", p); }
    ~InputA() { log_line("IDirectInput8A wrapper destroyed %p", real_); real_->Release(); }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **out) override {
        if (!out) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_IDirectInput8A) { *out=this; AddRef(); return S_OK; }
        HRESULT h=real_->QueryInterface(riid,out); log_line("Input::QueryInterface iid=%s hr=%08lX",guid_text(riid),h); return h;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs_; }
    ULONG STDMETHODCALLTYPE Release() override { ULONG n=--refs_; if(!n) delete this; return n; }
    HRESULT STDMETHODCALLTYPE CreateDevice(REFGUID g,LPDIRECTINPUTDEVICE8A *out,LPUNKNOWN outer) override {
        IDirectInputDevice8A *raw=nullptr; HRESULT h=real_->CreateDevice(g,&raw,outer);
        log_line("CreateDevice guid=%s hr=%08lX raw=%p",guid_text(g),h,raw);
        if(SUCCEEDED(h) && raw && out) *out=new DeviceA(raw); else if(out) *out=nullptr;
        return h;
    }
    HRESULT STDMETHODCALLTYPE EnumDevices(DWORD type,LPDIENUMDEVICESCALLBACKA cb,LPVOID context,DWORD flags) override {
        EnumContextA c{cb,context}; HRESULT h=real_->EnumDevices(type,enum_cb_a,&c,flags);
        log_line("EnumDevices complete type=%08lX flags=%08lX hr=%08lX",type,flags,h); return h;
    }
    HRESULT STDMETHODCALLTYPE GetDeviceStatus(REFGUID a) override { return real_->GetDeviceStatus(a); }
    HRESULT STDMETHODCALLTYPE RunControlPanel(HWND a,DWORD b) override { return real_->RunControlPanel(a,b); }
    HRESULT STDMETHODCALLTYPE Initialize(HINSTANCE a,DWORD b) override { return real_->Initialize(a,b); }
    HRESULT STDMETHODCALLTYPE FindDevice(REFGUID a,LPCSTR b,LPGUID c) override { return real_->FindDevice(a,b,c); }
    HRESULT STDMETHODCALLTYPE EnumDevicesBySemantics(LPCSTR a,LPDIACTIONFORMATA b,LPDIENUMDEVICESBYSEMANTICSCBA c,LPVOID d,DWORD e) override { return real_->EnumDevicesBySemantics(a,b,c,d,e); }
    HRESULT STDMETHODCALLTYPE ConfigureDevices(LPDICONFIGUREDEVICESCALLBACK a,LPDICONFIGUREDEVICESPARAMSA b,DWORD c,LPVOID d) override { return real_->ConfigureDevices(a,b,c,d); }
};

struct EnumContextW { LPDIENUMDEVICESCALLBACKW callback; LPVOID context; };
static BOOL CALLBACK enum_cb_w(LPCDIDEVICEINSTANCEW d,LPVOID opaque){
    auto*c=static_cast<EnumContextW*>(opaque);
    DIDEVICEINSTANCEW translated=*d;
    char product[260]{},instance[260]{};
    WideCharToMultiByte(CP_UTF8,0,d->tszProductName,-1,product,sizeof(product),nullptr,nullptr);
    WideCharToMultiByte(CP_UTF8,0,d->tszInstanceName,-1,instance,sizeof(instance),nullptr,nullptr);
    char pg[64],ig[64]; strcpy_s(pg,guid_text(d->guidProduct)); strcpy_s(ig,guid_text(d->guidInstance));
    log_line("EnumDevicesW item product='%s' instance='%s' productGuid=%s instanceGuid=%s type=%08lX",product,instance,pg,ig,d->dwDevType);
    BOOL result=c->callback(&translated,c->context);
    log_line("EnumDevicesW application callback returned %ld",result);
    return result;
}

class InputW final : public IDirectInput8W {
    IDirectInput8W*real_;
    std::atomic<ULONG> refs_{1};
public:
    explicit InputW(IDirectInput8W*p):real_(p){log_line("IDirectInput8W wrapper created %p",p);}
    ~InputW(){log_line("IDirectInput8W wrapper destroyed %p",real_);real_->Release();}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID i,void**o)override{if(!o)return E_POINTER;if(i==IID_IUnknown||i==IID_IDirectInput8W){*o=this;AddRef();return S_OK;}return real_->QueryInterface(i,o);}
    ULONG STDMETHODCALLTYPE AddRef()override{return ++refs_;}
    ULONG STDMETHODCALLTYPE Release()override{ULONG n=--refs_;if(!n)delete this;return n;}
    HRESULT STDMETHODCALLTYPE CreateDevice(REFGUID g,LPDIRECTINPUTDEVICE8W*out,LPUNKNOWN outer)override{IDirectInputDevice8W*raw=nullptr;HRESULT h=real_->CreateDevice(g,&raw,outer);log_line("CreateDeviceW guid=%s hr=%08lX raw=%p",guid_text(g),h,raw);if(SUCCEEDED(h)&&raw&&out){DIOBJECTDATAFORMAT objects[164];DIDATAFORMAT format=joystick2_format(objects);HRESULT df=raw->SetDataFormat(&format);DIPROPRANGE range{};range.diph.dwSize=sizeof(range);range.diph.dwHeaderSize=sizeof(range.diph);range.diph.dwHow=DIPH_DEVICE;range.lMin=-1000;range.lMax=1000;HRESULT rg=raw->SetProperty(DIPROP_RANGE,&range.diph);HRESULT cl=raw->SetCooperativeLevel(g_cooperative_window,DISCL_BACKGROUND|DISCL_NONEXCLUSIVE);HRESULT ac=raw->Acquire();log_line("CreateDeviceW auto-init dataFormat=%08lX range(-1000..1000)=%08lX cooperative(hwnd=%p)=%08lX acquire=%08lX",df,rg,g_cooperative_window,cl,ac);auto wrapped=new DeviceW(raw);*out=wrapped;if(SUCCEEDED(df)&&SUCCEEDED(ac))link_jconfig_device(wrapped);}else if(out)*out=nullptr;return h;}
    HRESULT STDMETHODCALLTYPE EnumDevices(DWORD t,LPDIENUMDEVICESCALLBACKW cb,LPVOID ctx,DWORD f)override{HMODULE m=GetModuleHandleA("JVSEmuSW.dll");log_line("EnumDevicesW callback=%p context=%p JVSEmuSW=%p callbackRva=%p",cb,ctx,m,m?(void*)((char*)cb-(char*)m):nullptr);EnumContextW c{cb,ctx};HRESULT h=real_->EnumDevices(t,enum_cb_w,&c,f);log_line("EnumDevicesW complete type=%08lX flags=%08lX hr=%08lX",t,f,h);return h;}
    HRESULT STDMETHODCALLTYPE GetDeviceStatus(REFGUID a)override{return real_->GetDeviceStatus(a);}
    HRESULT STDMETHODCALLTYPE RunControlPanel(HWND a,DWORD b)override{return real_->RunControlPanel(a,b);}
    HRESULT STDMETHODCALLTYPE Initialize(HINSTANCE a,DWORD b)override{return real_->Initialize(a,b);}
    HRESULT STDMETHODCALLTYPE FindDevice(REFGUID a,LPCWSTR b,LPGUID c)override{return real_->FindDevice(a,b,c);}
    HRESULT STDMETHODCALLTYPE EnumDevicesBySemantics(LPCWSTR a,LPDIACTIONFORMATW b,LPDIENUMDEVICESBYSEMANTICSCBW c,LPVOID d,DWORD e)override{return real_->EnumDevicesBySemantics(a,b,c,d,e);}
    HRESULT STDMETHODCALLTYPE ConfigureDevices(LPDICONFIGUREDEVICESCALLBACK a,LPDICONFIGUREDEVICESPARAMSW b,DWORD c,LPVOID d)override{return real_->ConfigureDevices(a,b,c,d);}
};

static HMODULE load_real() {
    if (g_real) return g_real;
    char sys[MAX_PATH], path[MAX_PATH];
    GetSystemDirectoryA(sys, MAX_PATH);
    _snprintf_s(path, MAX_PATH, _TRUNCATE, "%s\\dinput8.dll", sys);
    g_real = LoadLibraryA(path);
    log_line("Loaded real dinput8 '%s' module=%p", path, g_real);
    return g_real;
}

__declspec(dllexport) HRESULT WINAPI DirectInput8Create(HINSTANCE inst,DWORD ver,REFIID iid,LPVOID *out,LPUNKNOWN outer) {
    auto mod=load_real();
    if(!mod) return HRESULT_FROM_WIN32(GetLastError());
    auto fn=reinterpret_cast<DirectInput8CreateFn>(GetProcAddress(mod,"DirectInput8Create"));
    LPVOID raw=nullptr; HRESULT h=fn(inst,ver,iid,&raw,outer);
    log_line("DirectInput8Create ver=%08lX iid=%s hr=%08lX raw=%p",ver,guid_text(iid),h,raw);
    if(SUCCEEDED(h) && raw && iid==IID_IDirectInput8A && out) *out=new InputA(static_cast<IDirectInput8A *>(raw));
    else if(SUCCEEDED(h) && raw && iid==IID_IDirectInput8W && out) *out=new InputW(static_cast<IDirectInput8W *>(raw));
    else if(out) *out=raw;
    return h;
}

static HRESULT forward_simple(const char *name) {
    auto mod=load_real(); if(!mod) return E_FAIL;
    auto fn=reinterpret_cast<HRESULT (WINAPI *)()>(GetProcAddress(mod,name));
    return fn ? fn() : E_NOTIMPL;
}
__declspec(dllexport) HRESULT WINAPI DllCanUnloadNow(){ return forward_simple("DllCanUnloadNow"); }
extern "C" __declspec(dllexport) HRESULT WINAPI DllRegisterServer(){ return forward_simple("DllRegisterServer"); }
extern "C" __declspec(dllexport) HRESULT WINAPI DllUnregisterServer(){ return forward_simple("DllUnregisterServer"); }
__declspec(dllexport) HRESULT WINAPI DllGetClassObject(REFCLSID c,REFIID i,LPVOID *o){ auto m=load_real(); if(!m)return E_FAIL; auto f=reinterpret_cast<HRESULT(WINAPI*)(REFCLSID,REFIID,LPVOID*)>(GetProcAddress(m,"DllGetClassObject")); return f?f(c,i,o):E_NOTIMPL; }

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if(reason==DLL_PROCESS_ATTACH) {
        g_self=instance;
        DisableThreadLibraryCalls(instance);
        log_line("proxy process attach");
        HANDLE thread=CreateThread(nullptr,0,install_hasp_trace,nullptr,0,nullptr);
        if(thread) CloseHandle(thread);
    }
    if(reason==DLL_PROCESS_DETACH) log_line("proxy process detach");
    return TRUE;
}
