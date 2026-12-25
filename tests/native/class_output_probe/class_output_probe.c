/* Isolated GUI-process proof of parked NtUserGetClassName output copyback. */
#include <stdint.h>

typedef int32_t NTSTATUS;
typedef uint32_t ULONG;
typedef uint16_t WCHAR;
typedef void *HANDLE;
typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING;
typedef struct {
    NTSTATUS ExitStatus;
    void *PebBaseAddress;
    uintptr_t AffinityMask;
    int32_t BasePriority;
    uintptr_t UniqueProcessId;
    uintptr_t InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION;

#define IMPORT __declspec(dllimport)
#define NTAPI __stdcall
#define CURRENT_PROCESS ((HANDLE)(intptr_t)-1)
#define PREFIX "[class-output-probe]"
#define BUFFER_UNITS 64u
#define BUFFER_SENTINEL 0xa55au
#define GUARD_SENTINEL 0x5aa5u
#define LENGTH_SENTINEL 0x5au

_Static_assert(sizeof(UNICODE_STRING) == 16, "NT AMD64 UNICODE_STRING");
_Static_assert(sizeof(PROCESS_BASIC_INFORMATION) == 48, "NT AMD64 process information");
_Static_assert(__builtin_offsetof(PROCESS_BASIC_INFORMATION, UniqueProcessId) == 32,
               "NT AMD64 PID offset");

IMPORT NTSTATUS NTAPI NtDisplayString(UNICODE_STRING *);
IMPORT NTSTATUS NTAPI NtQueryInformationProcess(HANDLE, ULONG, void *, ULONG, ULONG *);
IMPORT NTSTATUS NTAPI NtTerminateProcess(HANDLE, NTSTATUS);
IMPORT NTSTATUS NTAPI LdrLoadDll(WCHAR *, ULONG *, UNICODE_STRING *, HANDLE *);
IMPORT HANDLE NTAPI NtUserGetForegroundWindow(void);
IMPORT int32_t NTAPI NtUserGetClassName(HANDLE, int32_t, UNICODE_STRING *);

static char *append(char *out, const char *text) {
    while (*text) *out++ = *text++;
    return out;
}

static char *hex32(char *out, uint32_t value) {
    static const char digits[] = "0123456789abcdef";
    for (int shift = 28; shift >= 0; shift -= 4) *out++ = digits[(value >> shift) & 15u];
    return out;
}

static char *hex64(char *out, uintptr_t value) {
    out = hex32(out, (uint32_t)(value >> 32));
    return hex32(out, (uint32_t)value);
}

static char *decimal(char *out, uintptr_t value) {
    char digits[20];
    unsigned count = 0;
    do {
        digits[count++] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value);
    while (count) *out++ = digits[--count];
    return out;
}

static void emit(const char *line) {
    WCHAR wide[256];
    unsigned count = 0;
    while (line[count] && count < 254) {
        wide[count] = (unsigned char)line[count];
        ++count;
    }
    wide[count++] = '\n';
    UNICODE_STRING message = {(uint16_t)(count * 2), (uint16_t)(count * 2), wide};
    (void)NtDisplayString(&message);
}

static NTSTATUS query_pid(uintptr_t *pid) {
    PROCESS_BASIC_INFORMATION info = {0};
    ULONG returned = 0;
    NTSTATUS status = NtQueryInformationProcess(CURRENT_PROCESS, 0, &info,
                                                sizeof(info), &returned);
    if (status != 0 || returned != sizeof(info) || info.UniqueProcessId == 0)
        return status != 0 ? status : (NTSTATUS)0xc0000001;
    *pid = info.UniqueProcessId;
    return 0;
}

static void terminate(NTSTATUS status) {
    (void)NtTerminateProcess(CURRENT_PROCESS, status);
    emit(PREFIX " FAIL TERMINATE-RETURNED");
    __builtin_trap();
}

static int valid_utf16(const WCHAR *buffer, unsigned units) {
    for (unsigned index = 0; index < units; ++index) {
        WCHAR value = buffer[index];
        if (value == 0) return 0;
        if (value >= 0xd800u && value <= 0xdbffu) {
            if (++index == units || buffer[index] < 0xdc00u || buffer[index] > 0xdfffu)
                return 0;
        } else if (value >= 0xdc00u && value <= 0xdfffu) {
            return 0;
        }
    }
    return 1;
}

static uint64_t result_hash(const WCHAR *buffer, unsigned units) {
    uint64_t hash = UINT64_C(14695981039346656037);
    /* The native copyback contract includes the UTF-16 NUL after Length. */
    for (unsigned index = 0; index <= units; ++index) {
        hash = (hash ^ (uint8_t)buffer[index]) * UINT64_C(1099511628211);
        hash = (hash ^ (uint8_t)(buffer[index] >> 8)) * UINT64_C(1099511628211);
    }
    return hash;
}

/* win32k makes a thread a GUI thread through user32's callback table. */
static NTSTATUS load_user32(void) {
    static WCHAR text[] = u"user32.dll";
    UNICODE_STRING name = {sizeof(text) - sizeof(WCHAR), sizeof(text), text};
    HANDLE module = 0;
    return LdrLoadDll(0, 0, &name, &module);
}

void WinMainCRTStartup(void) {
    uintptr_t before = 0, after = 0;
    NTSTATUS status = query_pid(&before);
    if (status != 0) {
        emit(PREFIX " FAIL BEGIN-PID");
        terminate(status);
    }
    char line[256], *out = append(line, PREFIX " BEGIN pid=");
    out = decimal(out, before);
    *out = 0;
    emit(line);

    /* #1045: without that table the call is answered with STATUS_NO_MEMORY, and the thread can
       still become a GUI thread later. */
    if ((uint32_t)(uintptr_t)NtUserGetForegroundWindow() != 0xc0000017u) {
        emit(PREFIX " FAIL GUI-WITHOUT-USER32");
        terminate((NTSTATUS)0xc0000001);
    }
    emit(PREFIX " NO-MEMORY-WITHOUT-USER32");
    status = load_user32();
    if (status != 0) {
        emit(PREFIX " FAIL LOAD-USER32");
        terminate(status);
    }

    HANDLE hwnd = NtUserGetForegroundWindow();
    if (hwnd == 0) {
        emit(PREFIX " FAIL NO-FOREGROUND-HWND");
        terminate((NTSTATUS)0xc0000001);
    }
    WCHAR buffer[BUFFER_UNITS + 2];
    for (unsigned index = 0; index < BUFFER_UNITS; ++index)
        buffer[index] = BUFFER_SENTINEL;
    buffer[BUFFER_UNITS] = GUARD_SENTINEL;
    buffer[BUFFER_UNITS + 1] = GUARD_SENTINEL;
    UNICODE_STRING name = {LENGTH_SENTINEL,
        (uint16_t)(BUFFER_UNITS * sizeof(WCHAR)), buffer};

    out = append(line, PREFIX " CALL pid=");
    out = decimal(out, before);
    out = append(out, " hwnd=0x");
    out = hex64(out, (uintptr_t)hwnd);
    out = append(out, " ssn=0x107c sentinel=0x5a");
    *out = 0;
    emit(line);
    int32_t characters = NtUserGetClassName(hwnd, 0, &name);

    status = query_pid(&after);
    /* The return value is the only length: win32k leaves name.Length as the caller set it, and
       callers such as Wine's IME code store the return value there themselves. */
    unsigned units = characters > 0 ? (unsigned)characters : 0;
    int changed = buffer[0] != BUFFER_SENTINEL;
    int bounded = name.Buffer == buffer && name.MaximumLength == BUFFER_UNITS * sizeof(WCHAR)
        && name.Length == LENGTH_SENTINEL && changed && units != 0 && units < BUFFER_UNITS
        && buffer[BUFFER_UNITS] == GUARD_SENTINEL
        && buffer[BUFFER_UNITS + 1] == GUARD_SENTINEL;
    uint64_t hash = bounded && buffer[units] == 0 ? result_hash(buffer, units) : 0;
    out = append(line, PREFIX " AFTER-CALL pid=");
    out = decimal(out, after);
    out = append(out, " chars=");
    out = decimal(out, units);
    out = append(out, " length=");
    out = decimal(out, units * sizeof(WCHAR));
    out = append(out, " changed=");
    out = decimal(out, (unsigned)changed);
    out = append(out, " hash=0x");
    out = hex64(out, hash);
    *out = 0;
    emit(line);

    if (status != 0 || after != before || !bounded || buffer[units] != 0
        || !valid_utf16(buffer, units)) {
        emit(PREFIX " FAIL CLASS-OUTPUT");
        terminate((NTSTATUS)0xc0000001);
    }
    out = append(line, PREFIX " PASS pid=");
    out = decimal(out, after);
    out = append(out, " hash=0x");
    out = hex64(out, hash);
    *out = 0;
    emit(line);
    terminate(0);
}
