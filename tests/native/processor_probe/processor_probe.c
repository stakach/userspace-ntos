/* Test-only console caller of the public, zero-argument ntdll export. */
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

void mainCRTStartup(void)
{
    static uint16_t message[] = {
        '[', 'p', 'r', 'o', 'c', 'e', 's', 's', 'o', 'r', '-', 'p', 'r', 'o', 'b', 'e',
        ']', ' ', 'c', 'a', 'l', 'l', '\n'
    };
    UNICODE_STRING text = {sizeof(message), sizeof(message), message};
    (void)NtDisplayString(&text);
    uint32_t processor = NtGetCurrentProcessorNumber();
    (void)NtTerminateProcess((HANDLE)(intptr_t)-1, (NTSTATUS)(processor + 1));
}
