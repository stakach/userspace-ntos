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
    static uint16_t call[] = {
        '[', 'p', 'r', 'o', 'c', 'e', 's', 's', 'o', 'r', '-', 'p', 'r', 'o', 'b', 'e',
        ']', ' ', 'c', 'a', 'l', 'l', '\n'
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
    UNICODE_STRING text = {sizeof(call), sizeof(call), call};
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
