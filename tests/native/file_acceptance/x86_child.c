/* The 32-bit program that file_acceptance.exe carries, writes to a file and runs. Its exit status
   says what it found. */
#include <stdint.h>

typedef int32_t NTSTATUS;
/* The import library decorates the exported names as __cdecl ones. */
#define IMPORT(name, ...) \
    extern NTSTATUS (__stdcall *const name)(__VA_ARGS__) __asm__("__imp__" #name)
IMPORT(NtQueryInformationProcess, void *, uint32_t, void *, uint32_t, uint32_t *);
IMPORT(NtAllocateVirtualMemory, void *, void **, uint32_t, uint32_t *, uint32_t, uint32_t);
IMPORT(NtTerminateProcess, void *, NTSTATUS);
#define CURRENT_PROCESS ((void *)-1)

static uint32_t teb(uint32_t offset)
{
    uint32_t value;
    __asm__ volatile("movl %%fs:(%1), %0" : "=r"(value) : "r"(offset));
    return value;
}

/* Resume after the faulting instruction, which has two bytes, and count the expected faults. */
static volatile uint32_t caught;
static int __cdecl handler(uint32_t *record, void *frame, uint8_t *context, void *dispatcher)
{
    (void)frame; (void)dispatcher;
    uint32_t *eip = (uint32_t *)(context + 0xb8);
    if (record[0] == 0xc000001d && record[3] == *eip) caught |= 1;
    if (record[0] == 0xc0000005 && record[4] == 2 && record[5] == 0 && record[6] == 0x10) caught |= 2;
    *eip += 2;
    return 0; /* ExceptionContinueExecution */
}

static int catches_faults(void)
{
    uint32_t kept = 0x13579bdf;
    struct { uint32_t next; void *handler; } registration = { teb(0), (void *)handler };
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&registration) : "memory");
    __asm__ volatile("ud2\n\t.byte 0x8b, 0x01" : "+b"(kept) : "c"(0x10) : "eax", "memory", "cc");
    __asm__ volatile("movl %0, %%fs:0" : : "r"(registration.next) : "memory");
    return caught == 3 && kept == 0x13579bdf;
}

void __stdcall NtProcessStartup(void *peb)
{
    /* PROCESS_BASIC_INFORMATION, then a canary. */
    uint32_t basic[7] = { [6] = 0x5a5a5a5a }, returned = 0, size = 0x1000, found = 0;
    uint32_t *memory = 0;
    if ((void *)teb(0x30) == peb) found |= 1;
    if (NtQueryInformationProcess(CURRENT_PROCESS, 0, basic, 24, &returned) == 0 && returned == 24
        && basic[6] == 0x5a5a5a5a) found |= 2;
    if (basic[1] == (uint32_t)peb && basic[4] == teb(0x20)) found |= 4;
    if (NtAllocateVirtualMemory(CURRENT_PROCESS, (void **)&memory, 0, &size, 0x3000, 4) == 0
        && size == 0x1000) {
        memory[1023] = 0x12345678;
        if (memory[0] == 0 && memory[1023] == 0x12345678) found |= 8;
    }
    if (catches_faults()) found |= 16;
    NtTerminateProcess(CURRENT_PROCESS, 0x32b17000 | found);
    for (;;) { }
}
