#ifndef NT_FOCUS_OBSERVER_FIXTURE_H
#define NT_FOCUS_OBSERVER_FIXTURE_H

#include <stdint.h>

typedef uint16_t WCHAR;
typedef uint32_t ULONG;
typedef uintptr_t ULONG_PTR;
typedef int32_t NTSTATUS;
typedef void *HANDLE;

#define IMPORT __declspec(dllimport)
#define NTAPI __stdcall
#define CURRENT_PROCESS ((HANDLE)(intptr_t)-1)

typedef struct {
    uint16_t Length;
    uint16_t MaximumLength;
    WCHAR *Buffer;
} UNICODE_STRING;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    UNICODE_STRING *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES;

typedef struct {
    NTSTATUS ExitStatus;
    void *PebBaseAddress;
    ULONG_PTR AffinityMask;
    int32_t BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION;

_Static_assert(sizeof(UNICODE_STRING) == 16, "NT AMD64 UNICODE_STRING");
_Static_assert(sizeof(OBJECT_ATTRIBUTES) == 48, "NT AMD64 OBJECT_ATTRIBUTES");
_Static_assert(sizeof(PROCESS_BASIC_INFORMATION) == 48, "NT AMD64 process information");
_Static_assert(__builtin_offsetof(PROCESS_BASIC_INFORMATION, UniqueProcessId) == 32,
               "NT AMD64 process PID offset");

IMPORT NTSTATUS NTAPI NtDisplayString(UNICODE_STRING *);
IMPORT NTSTATUS NTAPI NtQueryInformationProcess(HANDLE, ULONG, void *, ULONG, ULONG *);
IMPORT NTSTATUS NTAPI NtTerminateProcess(HANDLE, NTSTATUS);

static char *append(char *out, const char *text) {
    while (*text) *out++ = *text++;
    return out;
}

static char *decimal(char *out, ULONG_PTR value) {
    char digits[20];
    unsigned count = 0;
    do {
        digits[count++] = (char)('0' + value % 10u);
        value /= 10u;
    } while (value);
    while (count) *out++ = digits[--count];
    return out;
}

static char *hex_pointer(char *out, ULONG_PTR value) {
    static const char digits[] = "0123456789abcdef";
    out = append(out, "0x");
    for (int shift = 60; shift >= 0; shift -= 4)
        *out++ = digits[(value >> shift) & 15u];
    return out;
}

static void emit(const char *line) {
    WCHAR wide[512];
    unsigned count = 0;
    while (line[count] && count < 510) {
        wide[count] = (unsigned char)line[count];
        ++count;
    }
    wide[count++] = '\n';
    UNICODE_STRING message = {(uint16_t)(count * sizeof(WCHAR)),
                              (uint16_t)(count * sizeof(WCHAR)), wide};
    (void)NtDisplayString(&message);
}

static NTSTATUS own_pid(ULONG_PTR *pid) {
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
    emit("[focus-observer] FAIL TERMINATE-RETURNED");
    __builtin_trap();
}

#endif
