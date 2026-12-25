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
#define GA_PARENT 1u
#define PAUSE_100NS (INT64_C(5) * 10000)
#define DURATION_100NS (INT64_C(10) * 10000000)
#define LIMIT_100NS (INT64_C(60) * 10000000)
#define KLF_NOTELLSHELL 0x80u

_Static_assert(sizeof(UNICODE_STRING) == 16, "NT AMD64 UNICODE_STRING");
_Static_assert(sizeof(PROCESS_BASIC_INFORMATION) == 48, "NT AMD64 process information");
_Static_assert(__builtin_offsetof(PROCESS_BASIC_INFORMATION, UniqueProcessId) == 32,
               "NT AMD64 PID offset");

IMPORT NTSTATUS NTAPI NtDisplayString(UNICODE_STRING *);
IMPORT NTSTATUS NTAPI NtQueryInformationProcess(HANDLE, ULONG, void *, ULONG, ULONG *);
IMPORT NTSTATUS NTAPI NtTerminateProcess(HANDLE, NTSTATUS);
IMPORT NTSTATUS NTAPI LdrLoadDll(WCHAR *, ULONG *, UNICODE_STRING *, HANDLE *);
IMPORT NTSTATUS NTAPI NtDelayExecution(uint8_t, int64_t *);
IMPORT NTSTATUS NTAPI NtQuerySystemTime(int64_t *);
IMPORT NTSTATUS NTAPI NtTerminateThread(HANDLE, NTSTATUS);
IMPORT NTSTATUS NTAPI RtlCreateUserThread(HANDLE, void *, uint8_t, ULONG, uintptr_t *,
                                          uintptr_t *, void *, void *, HANDLE *, void *);
IMPORT HANDLE NTAPI NtUserLoadKeyboardLayoutEx(HANDLE, ULONG, void *, HANDLE,
                                               UNICODE_STRING *, ULONG, ULONG);
IMPORT HANDLE NTAPI NtUserGetForegroundWindow(void);
IMPORT HANDLE NTAPI NtUserGetAncestor(HANDLE, ULONG);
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

/* win32k reads a layout's DLL from disk while it holds its user lock, so each layout nobody has
   loaded yet makes other callers of win32k wait. */
static volatile uint32_t layouts_loaded, layouts_done;

static ULONG NTAPI load_layouts(void *unused) {
    static const uint16_t languages[] = {
        0x0407, 0x040c, 0x0410, 0x040a, 0x0809, 0x041d, 0x0406, 0x040b, 0x0413, 0x0414,
    };
    int64_t pause = -PAUSE_100NS;
    (void)unused;
    for (unsigned index = 0; index < sizeof(languages) / sizeof(languages[0]); ++index) {
        WCHAR text[9];
        char digits[8];
        (void)hex32(digits, languages[index]);
        for (unsigned digit = 0; digit < 8; ++digit) text[digit] = (unsigned char)digits[digit];
        text[8] = 0;
        UNICODE_STRING name = {8 * sizeof(WCHAR), sizeof(text), text};
        ULONG layout = ((ULONG)languages[index] << 16) | languages[index];
        if (NtUserLoadKeyboardLayoutEx(0, 0, 0, 0, &name, layout, KLF_NOTELLSHELL))
            layouts_loaded = layouts_loaded + 1;
        (void)NtDelayExecution(0, &pause);
    }
    layouts_done = 1;
    (void)NtTerminateThread((HANDLE)(intptr_t)-2, 0);
    return 0;
}

struct answer {
    int valid;
    unsigned units;
    uint64_t hash;
};

/* One call into buffers that show every byte win32k's answer did or did not reach. */
static struct answer class_name(HANDLE hwnd) {
    WCHAR buffer[BUFFER_UNITS + 2];
    for (unsigned index = 0; index < BUFFER_UNITS; ++index)
        buffer[index] = BUFFER_SENTINEL;
    buffer[BUFFER_UNITS] = GUARD_SENTINEL;
    buffer[BUFFER_UNITS + 1] = GUARD_SENTINEL;
    UNICODE_STRING name = {LENGTH_SENTINEL,
        (uint16_t)(BUFFER_UNITS * sizeof(WCHAR)), buffer};
    int32_t characters = NtUserGetClassName(hwnd, 0, &name);

    /* The return value is the only length: win32k leaves name.Length as the caller set it, and
       callers such as Wine's IME code store the return value there themselves. */
    struct answer answer = {0, characters > 0 ? (unsigned)characters : 0, 0};
    answer.valid = name.Buffer == buffer
        && name.MaximumLength == BUFFER_UNITS * sizeof(WCHAR)
        && name.Length == LENGTH_SENTINEL
        && answer.units != 0 && answer.units < BUFFER_UNITS
        && buffer[BUFFER_UNITS] == GUARD_SENTINEL
        && buffer[BUFFER_UNITS + 1] == GUARD_SENTINEL
        && buffer[answer.units] == 0 && valid_utf16(buffer, answer.units);
    if (answer.valid) answer.hash = result_hash(buffer, answer.units);
    return answer;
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

    HANDLE foreground = NtUserGetForegroundWindow();
    /* The desktop window outlives every call below; the foreground window need not. */
    HANDLE hwnd = foreground ? NtUserGetAncestor(foreground, GA_PARENT) : 0;
    if (hwnd == 0) {
        emit(PREFIX " FAIL NO-DESKTOP-HWND");
        terminate((NTSTATUS)0xc0000001);
    }

    out = append(line, PREFIX " CALL pid=");
    out = decimal(out, before);
    out = append(out, " hwnd=0x");
    out = hex64(out, (uintptr_t)hwnd);
    out = append(out, " ssn=0x107c sentinel=0x5a");
    *out = 0;
    emit(line);

    /* A call parks only when another thread holds win32k's user lock. The program cannot see
       that, so it repeats the call while a second thread loads keyboard layouts, and requires
       one answer throughout. */
    HANDLE loader = 0;
    status = RtlCreateUserThread(CURRENT_PROCESS, 0, 0, 0, 0, 0, (void *)load_layouts, 0,
                                 &loader, 0);
    if (status != 0) {
        emit(PREFIX " FAIL LAYOUT-THREAD");
        terminate(status);
    }
    int64_t start = 0, now = 0;
    int64_t pause = -PAUSE_100NS;
    struct answer first = {0};
    unsigned calls = 0;
    (void)NtQuerySystemTime(&start);
    do {
        struct answer answer = class_name(hwnd);
        if (calls++ == 0) first = answer;
        if (!answer.valid || answer.units != first.units || answer.hash != first.hash) {
            out = append(line, PREFIX " FAIL CLASS-OUTPUT call=");
            out = decimal(out, calls);
            out = append(out, " chars=");
            out = decimal(out, answer.units);
            *out = 0;
            emit(line);
            terminate((NTSTATUS)0xc0000001);
        }
        (void)NtDelayExecution(0, &pause);
        (void)NtQuerySystemTime(&now);
    } while (now - start < DURATION_100NS || (!layouts_done && now - start < LIMIT_100NS));

    out = append(line, PREFIX " LAYOUTS loaded=");
    out = decimal(out, layouts_loaded);
    out = append(out, " done=");
    out = decimal(out, layouts_done);
    *out = 0;
    emit(line);
    if (layouts_loaded == 0) {
        emit(PREFIX " FAIL NO-LAYOUT-LOADED");
        terminate((NTSTATUS)0xc0000001);
    }

    status = query_pid(&after);
    if (status != 0 || after != before) {
        emit(PREFIX " FAIL AFTER-PID");
        terminate((NTSTATUS)0xc0000001);
    }
    out = append(line, PREFIX " AFTER-CALL pid=");
    out = decimal(out, after);
    out = append(out, " calls=");
    out = decimal(out, calls);
    out = append(out, " chars=");
    out = decimal(out, first.units);
    out = append(out, " length=");
    out = decimal(out, first.units * sizeof(WCHAR));
    out = append(out, " changed=1 hash=0x");
    out = hex64(out, first.hash);
    *out = 0;
    emit(line);
    out = append(line, PREFIX " PASS pid=");
    out = decimal(out, after);
    out = append(out, " hash=0x");
    out = hex64(out, first.hash);
    *out = 0;
    emit(line);
    terminate(0);
}
