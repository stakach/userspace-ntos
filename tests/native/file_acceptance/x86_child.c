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
IMPORT(NtQueryVirtualMemory, void *, void *, uint32_t, void *, uint32_t, uint32_t *);
IMPORT(NtWaitForSingleObject, void *, uint32_t, const int64_t *);
IMPORT(NtQueryInformationThread, void *, uint32_t, void *, uint32_t, uint32_t *);
IMPORT(NtDelayExecution, uint32_t, const int64_t *);
IMPORT(NtClose, void *);
IMPORT(RtlCreateUserThread, void *, void *, uint32_t, uint32_t, uint32_t, uint32_t, void *, void *,
    void **, uint32_t *);
IMPORT(RtlExitUserThread, NTSTATUS);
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

static volatile uint32_t thread_found, thread_id, stack32, stack64;

/* Use more of the stack than was committed, page after page. */
static int grows_stack(void)
{
    uint32_t before = teb(8), marker, page = (uint32_t)&marker & ~0xfffu;
    for (uint32_t index = 0; index < 8; ++index) {
        page -= 0x1000;
        *(volatile uint32_t *)page = index;
        if (*(volatile uint32_t *)page != index) return 0;
    }
    return teb(8) < before && teb(8) <= page;
}

static uint32_t __stdcall thread(void *argument)
{
    uint32_t found = 0;
    if (teb(0x18) >= 0x10000 && teb(4) > (uint32_t)&found && teb(8) <= (uint32_t)&found) found |= 1;
    thread_id = teb(0x24);
    stack32 = teb(0xe0c);
    stack64 = *(volatile uint32_t *)(teb(0xf70) + 0x1478); /* the 64-bit TEB's DeallocationStack */
    caught = 0;
    if (catches_faults()) found |= 2;
    if (grows_stack()) found |= 4;
    if (argument == (void *)0x1234567) found |= 8;
    thread_found = found;
    RtlExitUserThread(0x4d);
    return 0;
}

static int is_free(uint32_t address)
{
    uint32_t info[7] = { 0 };
    return NtQueryVirtualMemory(CURRENT_PROCESS, (void *)address, 0, info, sizeof info, 0) == 0
        && info[4] == 0x10000; /* State: MEM_FREE */
}

/* Bit 0: the thread ran as it should. Bit 1: its stacks are free again. */
static uint32_t runs_thread(void)
{
    static const int64_t wait = -20 * 10000000LL, pause = -10 * 10000LL;
    uint32_t client[2] = { 0 }, basic[7] = { 0 }, result = 0;
    void *handle = 0;
    thread_found = 0;
    if (RtlCreateUserThread(CURRENT_PROCESS, 0, 0, 0, 0x40000, 0x2000, (void *)thread,
                            (void *)0x1234567, &handle, client)) return 0;
    if (NtWaitForSingleObject(handle, 0, &wait) == 0
        && NtQueryInformationThread(handle, 0, basic, 28, 0) == 0 && basic[0] == 0x4d
        && client[1] == thread_id && basic[3] == thread_id && thread_found == 15) result |= 1;
    NtClose(handle);
    for (int attempt = 0; attempt < 200 && !(result & 2); ++attempt) {
        if (is_free(stack32) && is_free(stack64)) result |= 2;
        else NtDelayExecution(0, &pause);
    }
    return stack32 && stack64 ? result : 0;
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
    if (grows_stack()) found |= 32;
    uint32_t threads = runs_thread();
    found |= threads << 6;
    /* More threads, one after another, than a process can have at a time. */
    for (int index = 0; index < 40 && threads == 3; ++index) threads = runs_thread();
    if (threads == 3) found |= 256;
    NtTerminateProcess(CURRENT_PROCESS, 0x32b17000 | found);
    for (;;) { }
}
