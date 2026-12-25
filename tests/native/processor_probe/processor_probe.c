/* Test-only console caller of public ntdll exports: a null access in a second thread must reach
 * the process's exception handlers (#1120), and the processor number call must return. */
#include <stdint.h>

typedef int32_t NTSTATUS;
typedef void *HANDLE;
typedef struct {
    uint16_t Length, MaximumLength;
    uint16_t *Buffer;
} UNICODE_STRING;

#define IMPORT __declspec(dllimport)
IMPORT NTSTATUS NtDisplayString(UNICODE_STRING *);
IMPORT uint32_t NtGetCurrentProcessorNumber(void);
IMPORT NTSTATUS NtTerminateProcess(HANDLE, NTSTATUS);
IMPORT NTSTATUS NtCreateThreadEx(HANDLE *, uint32_t, void *, HANDLE, void *, void *, uint32_t,
                                 uint64_t, uint64_t, uint64_t, void *);
IMPORT NTSTATUS NtTerminateThread(HANDLE, NTSTATUS);
IMPORT NTSTATUS NtWaitForSingleObject(HANDLE, uint8_t, int64_t *);
IMPORT void *RtlAddVectoredExceptionHandler(uint32_t, void *);

typedef struct {
    uint32_t Code, Flags;
    void *Record, *Address;
    uint32_t NumberParameters;
    uint64_t Information[15];
} EXCEPTION_RECORD;
typedef struct {
    EXCEPTION_RECORD *Record;
    uint8_t *Context;
} EXCEPTION_POINTERS;

enum { CONTEXT_RIP = 0xf8, NULL_READ_LENGTH = 2 };

/* mov eax, [rcx]; ret. A leaf function, so it needs no unwind data. */
extern uint32_t null_read(const uint32_t *address);
__asm__(".text\n.globl null_read\nnull_read:\n movl (%rcx), %eax\n ret\n");

static volatile uint32_t worker_null;

static int32_t skip_null_read(EXCEPTION_POINTERS *exception)
{
    EXCEPTION_RECORD *record = exception->Record;
    if (record->Code != 0xc0000005u || record->Address != (void *)null_read
        || record->NumberParameters != 2 || record->Information[0] != 0
        || record->Information[1] != 0)
        return 0;
    worker_null = 1;
    *(uint64_t *)(exception->Context + CONTEXT_RIP) += NULL_READ_LENGTH;
    return -1;
}

static uint32_t worker(void *argument)
{
    (void)null_read(argument);
    if (worker_null == 1)
        worker_null = 2;
    (void)NtTerminateThread((HANDLE)(intptr_t)-2, 0);
    return 0;
}

/* The worker resumed after its null read, and ended, within ten seconds. */
static int worker_null_access_is_caught(void)
{
    HANDLE thread = 0;
    int64_t timeout = -100000000;
    if (RtlAddVectoredExceptionHandler(1, (void *)skip_null_read) == 0)
        return 0;
    if (NtCreateThreadEx(&thread, 0x001fffff, 0, (HANDLE)(intptr_t)-1, (void *)worker, 0, 0, 0,
                         0, 0, 0) < 0)
        return 0;
    return NtWaitForSingleObject(thread, 0, &timeout) == 0 && worker_null == 2;
}

#define PROBE '[', 'p', 'r', 'o', 'c', 'e', 's', 's', 'o', 'r', '-', 'p', 'r', 'o', 'b', 'e', ']', ' '

void mainCRTStartup(void)
{
    static uint16_t call[] = {
        '[', 'p', 'r', 'o', 'c', 'e', 's', 's', 'o', 'r', '-', 'p', 'r', 'o', 'b', 'e',
        ']', ' ', 'c', 'a', 'l', 'l', '\n'
    };
    static uint16_t caught[] = {
        PROBE, 'w', 'o', 'r', 'k', 'e', 'r', '-', 'n', 'u', 'l', 'l', ' ',
        'c', 'a', 'u', 'g', 'h', 't', '\n'
    };
    static uint16_t lost[] = {
        PROBE, 'w', 'o', 'r', 'k', 'e', 'r', '-', 'n', 'u', 'l', 'l', ' ',
        'l', 'o', 's', 't', '\n'
    };
    static uint16_t display_return[] = {
        '[', 'p', 'r', 'o', 'c', 'e', 's', 's', 'o', 'r', '-', 'p', 'r', 'o', 'b', 'e',
        ']', ' ', 'd', 'i', 's', 'p', 'l', 'a', 'y', '-', 'r', 'e', 't', 'u', 'r', 'n', '\n'
    };
    uint16_t result[] = {
        '[', 'p', 'r', 'o', 'c', 'e', 's', 's', 'o', 'r', '-', 'p', 'r', 'o', 'b', 'e',
        ']', ' ', 'r', 'e', 's', 'u', 'l', 't', '=', '0', 'x',
        '0', '0', '0', '0', '0', '0', '0', '0', '\n'
    };
    UNICODE_STRING text = {sizeof(lost), sizeof(lost), lost};
    if (worker_null_access_is_caught()) {
        text.Length = text.MaximumLength = sizeof(caught);
        text.Buffer = caught;
    }
    (void)NtDisplayString(&text);
    text.Length = text.MaximumLength = sizeof(call);
    text.Buffer = call;
    (void)NtDisplayString(&text);
    text.Length = text.MaximumLength = sizeof(display_return);
    text.Buffer = display_return;
    (void)NtDisplayString(&text);
    uint32_t processor = NtGetCurrentProcessorNumber();
    for (unsigned index = 0; index < 8; ++index) {
        unsigned nibble = (processor >> (28 - 4 * index)) & 15u;
        result[27 + index] = (uint16_t)(nibble < 10 ? '0' + nibble : 'a' + nibble - 10);
    }
    text.Length = text.MaximumLength = sizeof(result);
    text.Buffer = result;
    (void)NtDisplayString(&text);
    (void)NtTerminateProcess((HANDLE)(intptr_t)-1, (NTSTATUS)(processor + 1));
}
