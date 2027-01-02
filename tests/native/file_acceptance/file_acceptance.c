/* Native user-mode File acceptance. All effects go through public ntdll exports. */
#include <stddef.h>
#include <stdint.h>

typedef int32_t NTSTATUS;
typedef void *HANDLE;
typedef struct { uint16_t Length, MaximumLength; uint16_t *Buffer; } UNICODE_STRING;
typedef struct { uint16_t Length, MaximumLength; const char *Buffer; } ANSI_STRING;
typedef struct {
    uint32_t Length; HANDLE RootDirectory; UNICODE_STRING *ObjectName;
    uint32_t Attributes; void *SecurityDescriptor; void *SecurityQualityOfService;
} OBJECT_ATTRIBUTES;
typedef struct { uintptr_t Status; uintptr_t Information; } IO_STATUS_BLOCK;
typedef struct { HANDLE UniqueProcess, UniqueThread; } CLIENT_ID;
typedef struct {
    NTSTATUS ExitStatus; void *PebBaseAddress; uintptr_t AffinityMask;
    int32_t BasePriority; uintptr_t UniqueProcessId, InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION;
typedef struct {
    NTSTATUS ExitStatus; void *TebBaseAddress; CLIENT_ID ClientId; uintptr_t AffinityMask;
    int32_t Priority, BasePriority;
} THREAD_BASIC_INFORMATION;
typedef struct {
    uint32_t Size; HANDLE Process, Thread; CLIENT_ID ClientId; uint64_t ImageInformation[8];
} RTL_USER_PROCESS_INFORMATION;
typedef NTSTATUS (*THREAD_START)(void *);
#define IMPORT __declspec(dllimport)
IMPORT NTSTATUS NtCreateFile(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *,
                            int64_t *, uint32_t, uint32_t, uint32_t, uint32_t, void *, uint32_t);
IMPORT NTSTATUS NtOpenFile(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, uint32_t, uint32_t);
IMPORT NTSTATUS NtCreateNamedPipeFile(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *,
                                      uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t,
                                      uint32_t, uint32_t, uint32_t, int64_t *);
IMPORT NTSTATUS NtQuerySecurityObject(HANDLE, uint32_t, void *, uint32_t, uint32_t *);
IMPORT NTSTATUS NtSetSecurityObject(HANDLE, uint32_t, void *);
IMPORT NTSTATUS NtFsControlFile(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, uint32_t,
                                void *, uint32_t, void *, uint32_t);
IMPORT NTSTATUS NtDeviceIoControlFile(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, uint32_t,
                                void *, uint32_t, void *, uint32_t);
IMPORT NTSTATUS NtSetInformationThread(HANDLE, uint32_t, void *, uint32_t);
IMPORT NTSTATUS NtOpenThreadToken(HANDLE, uint32_t, uint8_t, HANDLE *);
IMPORT NTSTATUS NtQueryInformationToken(HANDLE, uint32_t, void *, uint32_t, uint32_t *);
IMPORT NTSTATUS NtCreateMailslotFile(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *,
                                     uint32_t, uint32_t, uint32_t, int64_t *);
IMPORT NTSTATUS NtReadFile(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, uint32_t, int64_t *, uint32_t *);
IMPORT NTSTATUS NtWriteFile(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, uint32_t, int64_t *, uint32_t *);
IMPORT NTSTATUS NtQueryInformationFile(HANDLE, IO_STATUS_BLOCK *, void *, uint32_t, uint32_t);
IMPORT NTSTATUS NtSetInformationFile(HANDLE, IO_STATUS_BLOCK *, void *, uint32_t, uint32_t);
IMPORT NTSTATUS NtDuplicateObject(HANDLE, HANDLE, HANDLE, HANDLE *, uint32_t, uint32_t, uint32_t);
IMPORT NTSTATUS NtAllocateVirtualMemory(HANDLE, void **, uintptr_t, size_t *, uint32_t, uint32_t);
IMPORT NTSTATUS NtProtectVirtualMemory(HANDLE, void **, size_t *, uint32_t, uint32_t *);
IMPORT NTSTATUS NtFreeVirtualMemory(HANDLE, void **, size_t *, uint32_t);
IMPORT NTSTATUS NtCreateEvent(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, uint32_t, uint8_t);
IMPORT NTSTATUS NtCreateSemaphore(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, int32_t, int32_t);
IMPORT NTSTATUS NtCreateMutant(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, uint8_t);
IMPORT NTSTATUS NtCreateTimer(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, uint32_t);
IMPORT NTSTATUS NtCreateIoCompletion(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, uint32_t);
IMPORT NTSTATUS NtCreateJobObject(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *);
IMPORT NTSTATUS NtSetEvent(HANDLE, int32_t *);
IMPORT NTSTATUS NtCreateKeyedEvent(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, uint32_t);
IMPORT NTSTATUS NtWaitForKeyedEvent(HANDLE, void *, uint8_t, int64_t *);
IMPORT NTSTATUS NtReleaseKeyedEvent(HANDLE, void *, uint8_t, int64_t *);
IMPORT NTSTATUS NtCreateToken(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, uint32_t, void *, void *,
                              void *, void *, void *, void *, void *, void *, void *);
IMPORT NTSTATUS NtQueryObject(HANDLE, uint32_t, void *, uint32_t, uint32_t *);
IMPORT NTSTATUS NtMakeTemporaryObject(HANDLE);
IMPORT NTSTATUS NtMakePermanentObject(HANDLE);
IMPORT NTSTATUS RtlAdjustPrivilege(uint32_t, uint8_t, uint8_t, uint8_t *);
IMPORT NTSTATUS NtWaitForSingleObject(HANDLE, uint8_t, int64_t *);
IMPORT NTSTATUS NtNotifyChangeDirectoryFile(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *,
                                          void *, uint32_t, uint32_t, uint8_t);
IMPORT NTSTATUS RtlQueryInformationActivationContext(uint32_t, void *, void *, uint32_t, void *,
                                                   size_t, size_t *);
IMPORT NTSTATUS NtClose(HANDLE);
IMPORT NTSTATUS NtGetWriteWatch(HANDLE, uint32_t, void *, size_t, void **, uintptr_t *, uint32_t *);
IMPORT NTSTATUS NtResetWriteWatch(HANDLE, void *, size_t);
IMPORT NTSTATUS NtReadFileScatter(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void **, uint32_t,
                                 int64_t *, uint32_t *);
IMPORT NTSTATUS NtWriteFileGather(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void **, uint32_t,
                                 int64_t *, uint32_t *);
IMPORT NTSTATUS NtQueryVolumeInformationFile(HANDLE, IO_STATUS_BLOCK *, void *, uint32_t, uint32_t);
IMPORT NTSTATUS NtOpenProcessToken(HANDLE, uint32_t, HANDLE *);
IMPORT NTSTATUS RtlCreateAndSetSD(const void *, uint32_t, const void *, const void *, void **);
IMPORT NTSTATUS RtlCreateUserSecurityObject(const void *, uint32_t, const void *, const void *, uint8_t,
                                            const uint32_t *, void **);
IMPORT NTSTATUS RtlNewSecurityObject(void *, void *, void **, uint8_t, HANDLE, const uint32_t *);
IMPORT NTSTATUS RtlNewInstanceSecurityObject(uint8_t, uint8_t, uint64_t *, uint64_t *, void *, void *, void **,
                                             uint8_t, HANDLE, const uint32_t *);
IMPORT NTSTATUS RtlSetSecurityObject(uint32_t, void *, void **, const uint32_t *, HANDLE);
IMPORT NTSTATUS RtlDeleteSecurityObject(void **);
IMPORT NTSTATUS NtDuplicateToken(HANDLE, uint32_t, OBJECT_ATTRIBUTES *, uint8_t, uint32_t, HANDLE *);
IMPORT NTSTATUS RtlDefaultNpAcl(void **);
IMPORT NTSTATUS RtlRemovePrivileges(HANDLE, const uint32_t *, uint32_t);
IMPORT NTSTATUS NtQueryDirectoryFileEx(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *,
                                      uint32_t, uint32_t, uint32_t, UNICODE_STRING *);
IMPORT NTSTATUS NtNotifyChangeDirectoryFileEx(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *,
                                             void *, uint32_t, uint32_t, uint8_t, uint32_t);
IMPORT NTSTATUS NtGetContextThread(HANDLE, void *);
IMPORT NTSTATUS NtSetContextThread(HANDLE, void *);
IMPORT NTSTATUS NtResumeThread(HANDLE, uint32_t *);
IMPORT NTSTATUS NtCreateDebugObject(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, uint32_t);
IMPORT NTSTATUS NtDebugActiveProcess(HANDLE, HANDLE);
IMPORT NTSTATUS NtWaitForDebugEvent(HANDLE, unsigned char, int64_t *, void *);
IMPORT NTSTATUS NtDebugContinue(HANDLE, CLIENT_ID *, NTSTATUS);
IMPORT NTSTATUS NtReadVirtualMemory(HANDLE, const void *, void *, size_t, size_t *);
IMPORT void RtlCaptureContext(void *);
IMPORT void *RtlLookupFunctionEntry(uint64_t, uint64_t *, void *);
IMPORT void *RtlCreateHeap(uint32_t, void *, size_t, size_t, void *, void *);
IMPORT int32_t LdrAddLoadAsDataTable(void *, const uint16_t *, size_t, void *);
IMPORT int32_t LdrGetFileNameFromLoadAsDataTable(void *, uint16_t **);
IMPORT int32_t LdrRemoveLoadAsDataTable(void *, void **, size_t *, uint32_t);
IMPORT uint32_t EtwEventRegister(const void *, void *, void *, uint64_t *);
IMPORT uint32_t EtwEventUnregister(uint64_t);
IMPORT void *RtlDestroyHeap(void *);
IMPORT void *RtlAllocateHeap(void *, uint32_t, size_t);
IMPORT uint32_t RtlGetProcessHeaps(uint32_t, void **);
IMPORT NTSTATUS RtlWalkHeap(void *, void *);
IMPORT unsigned char RtlDoesFileExists_U(const uint16_t *);
IMPORT NTSTATUS RtlEnumProcessHeaps(NTSTATUS (*)(void *, void *), void *);
IMPORT void *RtlVirtualUnwind(uint32_t, uint64_t, uint64_t, void *, void *, void **, uint64_t *, void *);
IMPORT NTSTATUS LdrLoadDll(const uint16_t *, uint32_t *, UNICODE_STRING *, void **);
IMPORT NTSTATUS LdrUnloadDll(void *);
IMPORT NTSTATUS LdrGetDllHandle(const uint16_t *, uint32_t *, UNICODE_STRING *, void **);
IMPORT NTSTATUS LdrGetProcedureAddress(void *, const ANSI_STRING *, uint32_t, void **);
IMPORT NTSTATUS LdrRegisterDllNotification(uint32_t, void *, void *, void **);
IMPORT NTSTATUS LdrUnregisterDllNotification(void *);
IMPORT void *RtlFindExportedRoutineByName(void *, const char *);
IMPORT NTSTATUS RtlNormalizeString(uint32_t, const uint16_t *, int32_t, uint16_t *, int32_t *);
IMPORT NTSTATUS RtlIsNormalizedString(uint32_t, const uint16_t *, int32_t, unsigned char *);
IMPORT NTSTATUS RtlIdnToAscii(uint32_t, const uint16_t *, int32_t, uint16_t *, int32_t *);
IMPORT NTSTATUS RtlIdnToUnicode(uint32_t, const uint16_t *, int32_t, uint16_t *, int32_t *);
IMPORT void RtlUnwindEx(void *, void *, void *, void *, void *, void *);
IMPORT int __C_specific_handler(void *, void *, void *, void *);
IMPORT NTSTATUS RtlCreateTimerQueue(HANDLE *);
IMPORT NTSTATUS RtlCreateTimer(HANDLE, HANDLE *, void (*)(void *, uint8_t), void *, uint32_t, uint32_t, uint32_t);
IMPORT NTSTATUS RtlDeleteTimerQueueEx(HANDLE, HANDLE);
IMPORT NTSTATUS RtlRegisterWait(HANDLE *, HANDLE, void (*)(void *, uint8_t), void *, uint32_t, uint32_t);
IMPORT NTSTATUS RtlDeregisterWaitEx(HANDLE, HANDLE);
IMPORT void RtlUserThreadStart(void *, void *);
IMPORT void RtlExitUserThread(NTSTATUS);
IMPORT void *RtlAddVectoredExceptionHandler(uint32_t, void *);
IMPORT uint32_t RtlRemoveVectoredExceptionHandler(void *);
IMPORT double sin(double);
IMPORT double cos(double);
IMPORT double floor(double);
IMPORT double ceil(double);
IMPORT double fabs(double);
IMPORT NTSTATUS NtDisplayString(UNICODE_STRING *);
IMPORT NTSTATUS NtTerminateProcess(HANDLE, NTSTATUS);
IMPORT NTSTATUS NtCreateSection(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, int64_t *, uint32_t, uint32_t, HANDLE);
IMPORT NTSTATUS NtMapViewOfSection(HANDLE, HANDLE, void **, uintptr_t, size_t, int64_t *, size_t *,
                                  uint32_t, uint32_t, uint32_t);
IMPORT NTSTATUS NtUnmapViewOfSection(HANDLE, void *);
IMPORT NTSTATUS NtQuerySection(HANDLE, uint32_t, void *, size_t, size_t *);
IMPORT NTSTATUS NtFlushBuffersFile(HANDLE, IO_STATUS_BLOCK *);
IMPORT NTSTATUS NtSuspendProcess(HANDLE);
IMPORT NTSTATUS NtCreateUserProcess(HANDLE *, HANDLE *, uint32_t, uint32_t, OBJECT_ATTRIBUTES *,
                                    OBJECT_ATTRIBUTES *, uint32_t, uint32_t, void *, void *, void *);
IMPORT NTSTATUS RtlWow64GetProcessMachines(HANDLE, uint16_t *, uint16_t *);
IMPORT NTSTATUS RtlWow64GetThreadContext(HANDLE, void *);
IMPORT NTSTATUS RtlWow64SetThreadContext(HANDLE, const void *);
extern const unsigned char x86_child_file[], x86_child_file_end[];
IMPORT NTSTATUS NtResumeProcess(HANDLE);
IMPORT NTSTATUS NtSuspendThread(HANDLE, uint32_t *);
IMPORT NTSTATUS RtlCreateProcessParameters(void **, UNICODE_STRING *, UNICODE_STRING *,
                                           UNICODE_STRING *, UNICODE_STRING *, void *,
                                           UNICODE_STRING *, UNICODE_STRING *, UNICODE_STRING *,
                                           UNICODE_STRING *);
IMPORT NTSTATUS RtlDestroyProcessParameters(void *);
IMPORT NTSTATUS RtlCreateUserProcess(UNICODE_STRING *, uint32_t, void *, void *, void *, HANDLE,
                                     uint8_t, HANDLE, HANDLE, RTL_USER_PROCESS_INFORMATION *);
IMPORT NTSTATUS NtTerminateThread(HANDLE, NTSTATUS);
IMPORT NTSTATUS RtlCreateUserThread(HANDLE, void *, uint8_t, uint32_t, size_t, size_t,
                                  THREAD_START, void *, HANDLE *, CLIENT_ID *);
IMPORT NTSTATUS NtOpenKey(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *);
IMPORT NTSTATUS NtCreateKey(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, uint32_t, UNICODE_STRING *, uint32_t, uint32_t *);
IMPORT NTSTATUS NtSetValueKey(HANDLE, UNICODE_STRING *, uint32_t, uint32_t, const void *, uint32_t);
IMPORT NTSTATUS NtSaveKey(HANDLE, HANDLE);
IMPORT NTSTATUS NtRestoreKey(HANDLE, HANDLE, uint32_t);
IMPORT NTSTATUS NtQueryValueKey(HANDLE, UNICODE_STRING *, uint32_t, void *, uint32_t, uint32_t *);
IMPORT NTSTATUS NtQueryKey(HANDLE, uint32_t, void *, uint32_t, uint32_t *);
IMPORT NTSTATUS NtQuerySystemInformation(uint32_t, void *, uint32_t, uint32_t *);
IMPORT NTSTATUS NtQuerySystemInformationEx(uint32_t, const void *, uint32_t, void *, uint32_t, uint32_t *);
IMPORT NTSTATUS NtQueryInformationProcess(HANDLE, uint32_t, void *, uint32_t, uint32_t *);
IMPORT NTSTATUS NtSetInformationProcess(HANDLE, uint32_t, void *, uint32_t);
IMPORT NTSTATUS NtApphelpCacheControl(uint32_t, void *);
IMPORT NTSTATUS NtQueryInformationThread(HANDLE, uint32_t, void *, uint32_t, uint32_t *);
IMPORT NTSTATUS NtInitializeRegistry(uint16_t);
IMPORT NTSTATUS NtCreateDirectoryObject(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *);
IMPORT NTSTATUS NtOpenDirectoryObject(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *);
IMPORT NTSTATUS NtOpenEvent(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *);
IMPORT NTSTATUS NtCreatePrivateNamespace(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, void *);
IMPORT NTSTATUS NtOpenPrivateNamespace(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, void *);
IMPORT NTSTATUS NtDeletePrivateNamespace(HANDLE);
IMPORT void *RtlCreateBoundaryDescriptor(UNICODE_STRING *, uint32_t);
IMPORT NTSTATUS RtlAddSIDToBoundaryDescriptor(void **, void *);
IMPORT void RtlDeleteBoundaryDescriptor(void *);
IMPORT NTSTATUS NtQueryDirectoryObject(HANDLE, void *, uint32_t, uint8_t, uint8_t, uint32_t *, uint32_t *);
IMPORT NTSTATUS NtOpenSymbolicLinkObject(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *);
IMPORT NTSTATUS NtCreateSymbolicLinkObject(HANDLE *, uint32_t, OBJECT_ATTRIBUTES *, UNICODE_STRING *);
IMPORT NTSTATUS NtCreatePort(HANDLE *, OBJECT_ATTRIBUTES *, uint32_t, uint32_t, uint32_t);
IMPORT NTSTATUS NtConnectPort(HANDLE *, UNICODE_STRING *, void *, void *, void *, uint32_t *, void *, uint32_t *);
IMPORT NTSTATUS NtListenPort(HANDLE, void *);
IMPORT NTSTATUS NtAcceptConnectPort(HANDLE *, void *, void *, uint8_t, void *, void *);
IMPORT NTSTATUS NtQuerySymbolicLinkObject(HANDLE, UNICODE_STRING *, uint32_t *);

_Static_assert(sizeof(OBJECT_ATTRIBUTES) == 48, "AMD64 OBJECT_ATTRIBUTES");
_Static_assert(sizeof(IO_STATUS_BLOCK) == 16, "AMD64 IOSB");
_Static_assert(offsetof(IO_STATUS_BLOCK, Information) == 8, "IOSB Information");
_Static_assert(sizeof(UNICODE_STRING) == 16, "AMD64 string");
_Static_assert(sizeof(CLIENT_ID) == 16, "AMD64 CLIENT_ID");
_Static_assert(sizeof(PROCESS_BASIC_INFORMATION) == 48, "AMD64 process basic information");
_Static_assert(sizeof(THREAD_BASIC_INFORMATION) == 48, "AMD64 thread basic information");
_Static_assert(offsetof(PROCESS_BASIC_INFORMATION, UniqueProcessId) == 32, "AMD64 process PID");
#define CURRENT_PROCESS ((HANDLE)(intptr_t)-1)
#define CURRENT_THREAD ((HANDLE)(intptr_t)-2)
#define SUCCESS ((NTSTATUS)0)
#define AV ((NTSTATUS)0xc0000005u)
#define GUARD ((NTSTATUS)0x80000001u)
#define BAD_HANDLE ((NTSTATUS)0xc0000008u)
#define BAD_CLASS ((NTSTATUS)0xc0000003u)
#define BAD_LENGTH ((NTSTATUS)0xc0000004u)
#define ACCESS_DENIED ((NTSTATUS)0xc0000022u)
#define BAD_PARAMETER ((NTSTATUS)0xc000000du)
#define NOT_FOUND ((NTSTATUS)0xc0000225u)
#define NOT_DIRECTORY ((NTSTATUS)0xc0000103u)
#define TIMEOUT ((NTSTATUS)0x102)
#define NO_TOKEN ((NTSTATUS)0xc000007cu)
#define SENTINEL ((uintptr_t)0xababababababababu)
#define SYNC 0x00100000u
#define DIRECTORY 1u
#define NON_DIRECTORY 0x40u
#define SYNC_NONALERT 0x20u
#define DELETE_ON_CLOSE 0x1000u
#define PAGE_R 2u
#define PAGE_RW 4u
#define PAGE_NOACCESS 1u
#define PAGE_GUARD 0x100u
#define OBJ_PERMANENT 0x10u
#define OBJ_OPENIF 0x80u
#define TOKEN_ALL_ACCESS 0x000f01ffu

typedef struct { uint32_t LowPart; int32_t HighPart; } LUID;
typedef struct { void *Sid; uint32_t Attributes, Padding; } TOKEN_USER_INPUT;
typedef struct { uint32_t GroupCount, Padding; } TOKEN_GROUPS_EMPTY;
typedef struct { uint32_t PrivilegeCount; } TOKEN_PRIVILEGES_EMPTY;
typedef struct { void *PrimaryGroup; } TOKEN_PRIMARY_GROUP_INPUT;
typedef struct { char SourceName[8]; LUID SourceIdentifier; } TOKEN_SOURCE_INPUT;
typedef struct { UNICODE_STRING Name; uint16_t Text[128]; } TOKEN_NAME_OUTPUT;
_Static_assert(sizeof(TOKEN_USER_INPUT) == 16, "AMD64 TOKEN_USER");
_Static_assert(sizeof(TOKEN_GROUPS_EMPTY) == 8, "AMD64 TOKEN_GROUPS header");
_Static_assert(sizeof(TOKEN_SOURCE_INPUT) == 16, "AMD64 TOKEN_SOURCE");

static unsigned completed;
static unsigned registry_completed;
static unsigned keyed_completed;
static const unsigned char payload[16] = "native-file-io!";

static void emit(const char *case_name, const char *field, uint64_t actual, uint64_t expected)
{
    uint16_t buffer[256]; size_t n = 0;
    const char *parts[] = {"[file-acceptance] case=", case_name, " field=", field, " actual=0x"};
    const char digits[] = "0123456789abcdef";
    for (unsigned p = 0; p != 5; ++p)
        for (const char *s = parts[p]; *s && n < 180; ++s) buffer[n++] = (uint8_t)*s;
    for (int i = 15; i >= 0; --i) buffer[n++] = digits[(actual >> (i * 4)) & 15u];
    const char *suffix = " expected=0x";
    while (*suffix) buffer[n++] = (uint8_t)*suffix++;
    for (int i = 15; i >= 0; --i) buffer[n++] = digits[(expected >> (i * 4)) & 15u];
    buffer[n++] = '\n';
    UNICODE_STRING text = {(uint16_t)(n * 2), (uint16_t)(n * 2), buffer};
    (void)NtDisplayString(&text);
}

__attribute__((noreturn)) static void fail(void)
{
    emit("FAIL", "completed", completed, UINT32_MAX);
    (void)NtTerminateProcess(CURRENT_PROCESS, (NTSTATUS)0xc0000001u);
    __builtin_trap();
}
static void eq(const char *name, const char *field, uint64_t actual, uint64_t expected)
{
    emit(name, field, actual, expected);
    if (actual != expected) fail();
}
static void status(const char *name, NTSTATUS actual, NTSTATUS expected)
{ eq(name, "status", (uint32_t)actual, (uint32_t)expected); }
static void fill(void *data, size_t bytes, unsigned char value)
{ for (size_t i = 0; i < bytes; ++i) ((unsigned char *)data)[i] = value; }
static int same(const void *a, const void *b, size_t bytes)
{
    for (size_t i = 0; i < bytes; ++i)
        if (((const unsigned char *)a)[i] != ((const unsigned char *)b)[i]) return 0;
    return 1;
}
static uint64_t u64(const unsigned char *p)
{ uint64_t v = 0; for (unsigned i = 0; i != 8; ++i) v |= (uint64_t)p[i] << (i * 8); return v; }
static uint32_t u32(const unsigned char *p)
{ uint32_t v = 0; for (unsigned i = 0; i != 4; ++i) v |= (uint32_t)p[i] << (i * 8); return v; }
static int name_ends_with(const unsigned char *name, size_t bytes, const char *suffix)
{
    size_t units = 0; while (suffix[units]) ++units;
    if ((bytes & 1u) || bytes / 2 < units) return 0;
    size_t offset = bytes - units * 2;
    for (size_t i = 0; i < units; ++i) {
        uint16_t actual = (uint16_t)name[offset + i * 2] |
                          (uint16_t)name[offset + i * 2 + 1] << 8;
        uint16_t expected = (uint8_t)suffix[i];
        if (actual >= 'A' && actual <= 'Z') actual += 'a' - 'A';
        if (expected >= 'A' && expected <= 'Z') expected += 'a' - 'A';
        if (actual != expected) return 0;
    }
    return 1;
}
static IO_STATUS_BLOCK untouched(void)
{ IO_STATUS_BLOCK v = {SENTINEL, SENTINEL}; return v; }
static UNICODE_STRING string(const char *name, uint16_t *buffer)
{
    size_t n = 0; while (*name) buffer[n++] = (uint8_t)*name++;
    UNICODE_STRING result = {(uint16_t)(n * 2), (uint16_t)(n * 2), buffer}; return result;
}
static OBJECT_ATTRIBUTES attributes(HANDLE root, UNICODE_STRING *name)
{ OBJECT_ATTRIBUTES result = {48, root, name, 0x40, 0, 0}; return result; }
static void close_handle(HANDLE handle)
{ status("close", NtClose(handle), SUCCESS); }
static void query_position(HANDLE file, uint64_t expected)
{
    uint64_t position = UINT64_MAX; IO_STATUS_BLOCK iosb = untouched();
    status("position", NtQueryInformationFile(file, &iosb, &position, 8, 14), SUCCESS);
    eq("position", "information", iosb.Information, 8);
    eq("position", "offset", position, expected);
}
static uint32_t protect(void *page, uint32_t protection)
{
    size_t bytes = 4096; uint32_t old = 0;
    status("protect", NtProtectVirtualMemory(CURRENT_PROCESS, &page, &bytes, protection, &old), SUCCESS);
    return old;
}
static void nonsignaled(HANDLE event)
{
    int64_t poll = 0; status("event", NtWaitForSingleObject(event, 0, &poll), TIMEOUT);
}

static void query_cases(HANDLE file)
{
    _Alignas(8) unsigned char storage[512];
    IO_STATUS_BLOCK iosb = untouched(); fill(storage, sizeof(storage), 0xa5);
    status("file-all", NtQueryInformationFile(file, &iosb, storage + 8, 488, 18), SUCCESS);
    eq("file-all", "iosb-status", (uint32_t)iosb.Status, 0);
    eq("file-all", "iosb-padding", iosb.Status >> 32, 0xababababu);
    uint32_t name_bytes = u32(storage + 8 + 96);
    eq("file-all", "name-even", name_bytes & 1u, 0);
    emit("file-all", "name-bytes", name_bytes, name_bytes);
    uint64_t required = 100ull + name_bytes;
    if (required > 488 || name_bytes == 0 || (name_bytes & 1u)) fail();
    eq("file-all", "information", iosb.Information, required);
    eq("file-all", "name-suffix", name_ends_with(storage + 8 + 100, name_bytes,
           "\\ntos-file-acceptance.tmp"), 1);
    eq("file-all", "eof", u64(storage + 8 + 48), sizeof(payload));
    eq("file-all", "position", u64(storage + 8 + 80), sizeof(payload));
    eq("file-all", "mode", u32(storage + 8 + 88), SYNC_NONALERT | DELETE_ON_CLOSE);
    for (size_t i = 0; i < 8; ++i) if (storage[i] != 0xa5) fail();
    for (size_t i = 496; i < sizeof(storage); ++i) if (storage[i] != 0xa5) fail();
    emit("file-all", "boundary-canaries", 1, 1); ++completed;

    iosb = untouched(); fill(storage, sizeof(storage), 0xa5);
    status("short-standard", NtQueryInformationFile(file, &iosb, storage + 8, 23, 5), BAD_LENGTH);
    eq("short-standard", "iosb-status", iosb.Status, SENTINEL);
    for (size_t i = 0; i < sizeof(storage); ++i) if (storage[i] != 0xa5) fail();
    ++completed;

    iosb = untouched();
    status("query-class-before-probe", NtQueryInformationFile((HANDLE)0x12345678, 0, 0, 24, 0), BAD_CLASS);
    status("query-length-before-probe", NtQueryInformationFile((HANDLE)0x12345678, 0, 0, 1, 5), BAD_LENGTH);
    status("query-probe-before-handle", NtQueryInformationFile((HANDLE)0x12345678, 0, storage, 24, 5), AV);
    status("read-handle-before-probe", NtReadFile((HANDLE)0x12345678, 0, 0, 0, 0, 0, 8, 0, 0), BAD_HANDLE);
    status("write-handle-before-probe", NtWriteFile((HANDLE)0x12345678, 0, 0, 0, 0, 0, 8, 0, 0), BAD_HANDLE);
    ++completed;
}

static void fault_cases(HANDLE file)
{
    void *allocation = 0; size_t bytes = 8192;
    status("allocate", NtAllocateVirtualMemory(CURRENT_PROCESS, &allocation, 0, &bytes, 0x3000, PAGE_RW), SUCCESS);
    eq("allocate", "size", bytes, 8192);
    unsigned char *base = allocation;
    fill(base, 8192, 0xcc);
    HANDLE event = 0;
    status("event-create", NtCreateEvent(&event, 0x001f0003, 0, 0, 0), SUCCESS);
    int64_t offset = 0;
    fill(base + 4096, 16, 0xab);
    protect(base + 4096, PAGE_RW | PAGE_GUARD);
    status("create-options-before-handle", NtCreateFile((HANDLE *)(base + 4096),
           SYNC | 1, 0, 0, 0, 0, 7, 1,
           0x80000000u | NON_DIRECTORY | SYNC_NONALERT, 0, 0), (NTSTATUS)0xc000000du);
    eq("create-options-before-handle", "old-protection",
       protect(base + 4096, PAGE_RW), PAGE_RW | PAGE_GUARD);
    eq("create-options-before-handle", "handle-unchanged", u64(base + 4096), SENTINEL);
    eq("create-options-before-handle", "protected-output-unchanged", u64(base + 4104), SENTINEL);
    for (unsigned ea_fault = 0; ea_fault != 2; ++ea_fault) {
        const char *name = ea_fault ? "create-ea-before-attributes" : "create-allocation-before-attributes";
        HANDLE handle = (HANDLE)SENTINEL;
        IO_STATUS_BLOCK iosb = untouched();
        fill(base + 4096, 16, 0xab);
        protect(base + 4096, PAGE_RW | PAGE_GUARD);
        status(name, NtCreateFile(&handle, SYNC | 1, 0, &iosb,
               ea_fault ? 0 : (int64_t *)(base + 4096), 0, 7, 1,
               NON_DIRECTORY | SYNC_NONALERT, ea_fault ? base + 4096 : 0,
               ea_fault ? 4 : 0), GUARD);
        eq(name, "old-protection", protect(base + 4096, PAGE_RW), PAGE_RW);
        eq(name, "handle-unchanged", (uintptr_t)handle, SENTINEL);
        eq(name, "iosb-status", iosb.Status, SENTINEL);
        eq(name, "iosb-information", iosb.Information, SENTINEL);
        eq(name, "input-unchanged", u64(base + 4096), SENTINEL);
    }
    for (unsigned iosb_fault = 0; iosb_fault != 2; ++iosb_fault) {
        const char *name = iosb_fault ? "open-iosb-before-attributes" : "open-handle-before-iosb";
        HANDLE handle = (HANDLE)SENTINEL;
        fill(base + 4096, 16, 0xab);
        protect(base + 4096, PAGE_RW | PAGE_GUARD);
        status(name, NtOpenFile(iosb_fault ? &handle : (HANDLE *)(base + 4096),
               SYNC | 1, 0, iosb_fault ? (IO_STATUS_BLOCK *)(base + 4096) : 0,
               7, NON_DIRECTORY | SYNC_NONALERT), GUARD);
        eq(name, "old-protection", protect(base + 4096, PAGE_RW), PAGE_RW);
        eq(name, "handle-unchanged", iosb_fault ? (uintptr_t)handle : u64(base + 4096), SENTINEL);
        eq(name, "protected-output-unchanged", u64(base + 4104), SENTINEL);
        name = iosb_fault ? "create-iosb-before-attributes" : "create-handle-before-iosb";
        handle = (HANDLE)SENTINEL;
        fill(base + 4096, 16, 0xab);
        protect(base + 4096, PAGE_RW | PAGE_GUARD);
        status(name, NtCreateFile(iosb_fault ? &handle : (HANDLE *)(base + 4096),
               SYNC | 1, 0, iosb_fault ? (IO_STATUS_BLOCK *)(base + 4096) : 0,
               0, 0, 7, 1, NON_DIRECTORY | SYNC_NONALERT, 0, 0), GUARD);
        eq(name, "old-protection", protect(base + 4096, PAGE_RW), PAGE_RW);
        eq(name, "handle-unchanged", iosb_fault ? (uintptr_t)handle : u64(base + 4096), SENTINEL);
        eq(name, "protected-output-unchanged", u64(base + 4104), SENTINEL);
    }
    {
        HANDLE handle = (HANDLE)SENTINEL;
        IO_STATUS_BLOCK iosb = untouched();
        protect(base + 4096, PAGE_NOACCESS);
        status("open-attributes-after-outputs", NtOpenFile(&handle, SYNC | 1,
               (OBJECT_ATTRIBUTES *)(base + 4096), &iosb, 7, NON_DIRECTORY | SYNC_NONALERT), AV);
        eq("open-attributes-after-outputs", "handle-unchanged", (uintptr_t)handle, SENTINEL);
        eq("open-attributes-after-outputs", "iosb-status", iosb.Status, SENTINEL);
        eq("open-attributes-after-outputs", "iosb-information", iosb.Information, SENTINEL);
        eq("open-attributes-after-outputs", "old-protection", protect(base + 4096, PAGE_RW), PAGE_NOACCESS);
    }
    fill(base + 4096, 16, 0xcc);
    for (unsigned guard = 0; guard != 2; ++guard) {
        NTSTATUS expected = guard ? GUARD : AV;
        const char *name = guard ? "guard-query-output" : "noaccess-query-output";
        protect(base + 4096, guard ? PAGE_RW | PAGE_GUARD : PAGE_NOACCESS);
        IO_STATUS_BLOCK iosb = untouched();
        status(name, NtQueryInformationFile(file, &iosb, base + 4088, 24, 5), expected);
        eq(name, "iosb-status", iosb.Status, SENTINEL);
        eq(name, "iosb-information", iosb.Information, SENTINEL);
        uint32_t old = protect(base + 4096, PAGE_RW);
        eq(name, "old-protection", old, guard ? PAGE_RW : PAGE_NOACCESS);
        for (size_t i = 4088; i < 4112; ++i) if (base[i] != 0xcc) fail();
        emit(name, "output-unchanged", 1, 1);
        query_position(file, sizeof(payload)); nonsignaled(event); ++completed;
    }

    /* The four-byte scalar is readable, but NT captures the complete supplied Length
       after acquiring the synchronous File. A trailing refusal must not change mode. */
    for (unsigned guard = 0; guard != 2; ++guard) {
        const char *name = guard ? "mode-guard-span" : "mode-noaccess-span";
        uint32_t *requested = (uint32_t *)(base + 4092);
        *requested = 0x10; /* would switch the shared File to synchronous alertable */
        protect(base + 4096, guard ? PAGE_RW | PAGE_GUARD : PAGE_NOACCESS);
        IO_STATUS_BLOCK iosb = untouched();
        status(name, NtSetInformationFile(file, &iosb, requested, 8, 16), guard ? GUARD : AV);
        eq(name, "iosb-status", iosb.Status, SENTINEL);
        eq(name, "iosb-information", iosb.Information, SENTINEL);
        eq(name, "input-scalar", *requested, 0x10);
        protect(base + 4096, PAGE_RW);
        uint32_t mode = UINT32_MAX;
        status(guard ? "mode-guard-span-query" : "mode-noaccess-span-query",
               NtQueryInformationFile(file, &iosb, &mode, 4, 16), SUCCESS);
        eq(name, "mode", mode, DELETE_ON_CLOSE | SYNC_NONALERT);
        query_position(file, sizeof(payload));
        ++completed;
    }

    protect(base + 4096, PAGE_NOACCESS);
    IO_STATUS_BLOCK iosb = untouched();
    status("read-output-crossing", NtReadFile(file, event, 0, 0, &iosb, base + 4088, 16, &offset, 0), AV);
    eq("read-output-crossing", "iosb-status", iosb.Status, SENTINEL);
    eq("read-output-crossing", "iosb-information", iosb.Information, SENTINEL);
    int64_t poll = 0;
    status("read-output-fault-file-wait", NtWaitForSingleObject(file, 0, &poll), SUCCESS);
    query_position(file, sizeof(payload)); nonsignaled(event); ++completed;

    HANDLE write_event = 0;
    status("write-fault-event-create", NtCreateEvent(&write_event, 0x001f0003, 0, 0, 1), SUCCESS);
    status("write-input-crossing", NtWriteFile(file, write_event, 0, 0, &iosb, base + 4088, 16, &offset, 0), AV);
    eq("write-input-crossing", "iosb-status", iosb.Status, SENTINEL);
    eq("write-input-crossing", "iosb-information", iosb.Information, SENTINEL);
    status("write-input-fault-file-wait", NtWaitForSingleObject(file, 0, &poll), TIMEOUT);
    query_position(file, sizeof(payload)); nonsignaled(write_event);
    status("write-fault-event-close", NtClose(write_event), SUCCESS);

    protect(base + 4096, PAGE_RW | PAGE_GUARD);
    iosb = untouched(); write_event = 0;
    status("write-guard-event-create", NtCreateEvent(&write_event, 0x001f0003, 0, 0, 1), SUCCESS);
    status("write-input-guard", NtWriteFile(file, write_event, 0, 0, &iosb,
           base + 4088, 16, &offset, 0), GUARD);
    eq("write-input-guard", "iosb-status", iosb.Status, SENTINEL);
    eq("write-input-guard", "iosb-information", iosb.Information, SENTINEL);
    status("write-input-guard-file-wait", NtWaitForSingleObject(file, 0, &poll), TIMEOUT);
    status("write-input-guard-event-wait", NtWaitForSingleObject(write_event, 0, &poll), TIMEOUT);
    eq("write-input-guard", "old-protection", protect(base + 4096, PAGE_RW), PAGE_RW);
    uint64_t position = UINT64_MAX; IO_STATUS_BLOCK position_iosb = untouched();
    status("write-input-guard-position", NtQueryInformationFile(file, &position_iosb,
           &position, sizeof(position), 14), SUCCESS);
    eq("write-input-guard", "position", position, sizeof(payload));
    status("write-guard-event-close", NtClose(write_event), SUCCESS);

    /* Optional scalar pointers fault before the initially signaled Event is reset. */
    for (unsigned key_case = 0; key_case != 2; ++key_case) {
        const char *name = key_case ? "write-key-guard" : "write-offset-noaccess";
        fill(base + 4088, 16, 0);
        protect(base + 4096, key_case ? PAGE_RW | PAGE_GUARD : PAGE_NOACCESS);
        HANDLE scalar_event = 0;
        status(key_case ? "write-key-event-create" : "write-offset-event-create",
               NtCreateEvent(&scalar_event, 0x001f0003, 0, 0, 1), SUCCESS);
        iosb = untouched();
        status(name, NtWriteFile(file, scalar_event, 0, 0, &iosb, (void *)payload,
               sizeof(payload), key_case ? &offset : (int64_t *)(base + 4092),
               key_case ? (uint32_t *)(base + 4096) : 0), key_case ? GUARD : AV);
        eq(name, "iosb-status", iosb.Status, SENTINEL);
        eq(name, "iosb-information", iosb.Information, SENTINEL);
        status(key_case ? "write-key-event-wait" : "write-offset-event-wait",
               NtWaitForSingleObject(scalar_event, 0, &poll), SUCCESS);
        status(key_case ? "write-key-file-wait" : "write-offset-file-wait",
               NtWaitForSingleObject(file, 0, &poll), SUCCESS);
        eq(name, "old-protection", protect(base + 4096, PAGE_RW),
           key_case ? PAGE_RW : PAGE_NOACCESS);
        position = UINT64_MAX; position_iosb = untouched();
        status(key_case ? "write-key-position" : "write-offset-position",
               NtQueryInformationFile(file, &position_iosb, &position, sizeof(position), 14), SUCCESS);
        eq(name, "position", position, sizeof(payload));
        status(key_case ? "write-key-event-close" : "write-offset-event-close",
               NtClose(scalar_event), SUCCESS);
    }
    ++completed;
    protect(base + 4096, PAGE_NOACCESS);

    /* IOSB probe spans both words before provider entry; no terminal IOSB publication occurs. */
    uintptr_t *partial = (uintptr_t *)(base + 4088); *partial = SENTINEL;
    status("read-iosb-crossing", NtReadFile(file, event, 0, 0, (IO_STATUS_BLOCK *)partial,
           base, 16, &offset, 0), AV);
    eq("read-iosb-crossing", "status-word", *partial, SENTINEL);
    query_position(file, sizeof(payload)); nonsignaled(event); ++completed;
    protect(base + 4096, PAGE_RW);

    unsigned char readback[16]; iosb = untouched();
    status("content-after-faults", NtReadFile(file, 0, 0, 0, &iosb, readback, 16, &offset, 0), SUCCESS);
    eq("content-after-faults", "information", iosb.Information, sizeof(payload));
    eq("content-after-faults", "unchanged", same(readback, payload, sizeof(payload)), 1);
    ++completed;
    close_handle(event);
    bytes = 0; status("free", NtFreeVirtualMemory(CURRENT_PROCESS, &allocation, &bytes, 0x8000), SUCCESS);
}

static void mode_cases(HANDLE file)
{
    HANDLE duplicate = 0;
    status("mode-duplicate", NtDuplicateObject(CURRENT_PROCESS, file, CURRENT_PROCESS,
           &duplicate, 0, 0, 2), SUCCESS);
    uint32_t requested = 0x16; /* write-through, sequential, synchronous alertable */
    IO_STATUS_BLOCK iosb = untouched();
    status("mode-set", NtSetInformationFile(file, &iosb, &requested, 4, 16), SUCCESS);
    eq("mode-set", "information", iosb.Information, 0);
    eq("mode-set", "padding", iosb.Status >> 32, 0xababababu);
    uint32_t queried = UINT32_MAX;
    status("mode-query-duplicate", NtQueryInformationFile(duplicate, &iosb, &queried, 4, 16), SUCCESS);
    eq("mode-query-duplicate", "mode", queried, DELETE_ON_CLOSE | requested);
    _Alignas(8) unsigned char all[512]; fill(all, sizeof(all), 0xa5);
    status("mode-all-duplicate", NtQueryInformationFile(duplicate, &iosb, all, sizeof(all), 18), SUCCESS);
    eq("mode-all-duplicate", "mode", u32(all + 88), DELETE_ON_CLOSE | requested);
    eq("mode-all-duplicate", "position", u64(all + 80), sizeof(payload));
    ++completed;

    requested = 0x30; /* mutually exclusive synchronous flags */
    status("mode-reject", NtSetInformationFile(duplicate, &iosb, &requested, 4, 16), (NTSTATUS)0xc000000du);
    status("mode-reject-query", NtQueryInformationFile(file, &iosb, &queried, 4, 16), SUCCESS);
    eq("mode-reject-query", "mode", queried, DELETE_ON_CLOSE | 0x16);
    requested = SYNC_NONALERT;
    status("mode-restore", NtSetInformationFile(duplicate, &iosb, &requested, 4, 16), SUCCESS);
    status("mode-restore-query", NtQueryInformationFile(file, &iosb, &queried, 4, 16), SUCCESS);
    eq("mode-restore-query", "mode", queried, DELETE_ON_CLOSE | SYNC_NONALERT);
    close_handle(duplicate);
    ++completed;
}

static NTSTATUS registry_worker(void *context)
{
    (void)context;
    uint16_t units[128];
    UNICODE_STRING name = string("\\Registry\\Machine\\Software\\Classes", units);
    OBJECT_ATTRIBUTES attrs = attributes(0, &name);
    HANDLE key = 0;
    status("registry-worker-open", NtOpenKey(&key, 1, &attrs), SUCCESS);
    /* ResultLength is an actual local on the independently registered worker stack. */
    uint32_t required = UINT32_MAX;
    status("registry-worker-size", NtQueryKey(key, 3, 0, 0, &required), (NTSTATUS)0xc0000023u);
    eq("registry-worker-size", "required", required, 4u + name.Length);
    _Alignas(8) unsigned char storage[256]; fill(storage, sizeof(storage), 0xa5);
    if (required > sizeof(storage) - 16) fail();
    uint32_t returned = UINT32_MAX;
    status("registry-worker-name", NtQueryKey(key, 3, storage + 8, required, &returned), SUCCESS);
    eq("registry-worker-name", "required", returned, required);
    eq("registry-worker-name", "name-length", u32(storage + 8), name.Length);
    for (size_t i = 0; i < name.Length / 2; ++i) {
        uint16_t actual = (uint16_t)storage[12 + i * 2] | (uint16_t)storage[13 + i * 2] << 8;
        uint16_t expected = units[i];
        if (actual >= 'A' && actual <= 'Z') actual += 'a' - 'A';
        if (expected >= 'A' && expected <= 'Z') expected += 'a' - 'A';
        if (actual != expected) { eq("registry-worker-name", "unit", actual, expected); fail(); }
    }
    for (size_t i = 0; i < 8; ++i) if (storage[i] != 0xa5) fail();
    for (size_t i = 8 + required; i < sizeof(storage); ++i) if (storage[i] != 0xa5) fail();
    emit("registry-worker-name", "name-and-canaries", 1, 1);
    close_handle(key);
    __atomic_store_n(&registry_completed, 1, __ATOMIC_RELEASE);
    NTSTATUS returned_status = NtTerminateThread(CURRENT_THREAD, SUCCESS);
    emit("FAIL-THREAD-EXIT-RETURNED", "status", (uint32_t)returned_status, UINT32_MAX);
    fail();
}

static void registry_case(void)
{
    HANDLE worker = 0; CLIENT_ID id = {0, 0};
    status("registry-worker-create", RtlCreateUserThread(CURRENT_PROCESS, 0, 0, 0,
           0, 0, registry_worker, 0, &worker, &id), SUCCESS);
    if (worker == 0 || id.UniqueThread == 0) fail();
    int64_t timeout = -100000000ll;
    status("registry-worker-wait", NtWaitForSingleObject(worker, 0, &timeout), SUCCESS);
    eq("registry-worker-wait", "completed", __atomic_load_n(&registry_completed, __ATOMIC_ACQUIRE), 1);
    close_handle(worker); ++completed;
}

typedef struct { HANDLE object, ready; } KEYED_WORKER_CONTEXT;
#define KEYED_FIXTURE_KEY ((void *)(uintptr_t)0x78607860u)

static NTSTATUS keyed_worker(void *opaque)
{
    KEYED_WORKER_CONTEXT *context = (KEYED_WORKER_CONTEXT *)opaque;
    status("keyed-worker-ready", NtSetEvent(context->ready, 0), SUCCESS);
    int64_t timeout = -100000000ll; /* Ten seconds, bounded even if the main thread fails. */
    status("keyed-a-wait", NtWaitForKeyedEvent(context->object, KEYED_FIXTURE_KEY,
           0, &timeout), SUCCESS);
    __atomic_store_n(&keyed_completed, 1, __ATOMIC_RELEASE);
    NTSTATUS returned = NtTerminateThread(CURRENT_THREAD, SUCCESS);
    emit("FAIL-THREAD-EXIT-RETURNED", "status", (uint32_t)returned, UINT32_MAX);
    fail();
}

static void keyed_cross_object_case(void)
{
    OBJECT_ATTRIBUTES oa = {sizeof(oa), 0, 0, 0, 0, 0};
    HANDLE a = 0, b = 0, ready = 0, worker = 0;
    status("keyed-a-create", NtCreateKeyedEvent(&a, 0x001f0003u, &oa, 0), SUCCESS);
    status("keyed-b-create", NtCreateKeyedEvent(&b, 0x001f0003u, &oa, 0), SUCCESS);
    eq("keyed-distinct-handles", "value", a != b, 1);
    status("keyed-ready-create", NtCreateEvent(&ready, 0x001f0003u, &oa, 1, 0), SUCCESS);
    KEYED_WORKER_CONTEXT context = {a, ready};
    CLIENT_ID id = {0, 0};
    status("keyed-worker-create", RtlCreateUserThread(CURRENT_PROCESS, 0, 0, 0,
           0, 0, keyed_worker, &context, &worker, &id), SUCCESS);
    if (!worker || !id.UniqueThread) fail();
    int64_t ready_timeout = -100000000ll;
    status("keyed-ready-wait", NtWaitForSingleObject(ready, 0, &ready_timeout), SUCCESS);

    /* B has the same process and key as A but a different object identity. The
       release must park and time out while the worker remains waiting on A. */
    int64_t short_timeout = -10000000ll; /* One second for the worker to enter A's wait. */
    status("keyed-b-release", NtReleaseKeyedEvent(b, KEYED_FIXTURE_KEY,
           0, &short_timeout), TIMEOUT);
    int64_t worker_poll = 0;
    status("keyed-worker-still-waiting", NtWaitForSingleObject(worker, 0, &worker_poll), TIMEOUT);
    int64_t release_timeout = -100000000ll;
    status("keyed-a-release", NtReleaseKeyedEvent(a, KEYED_FIXTURE_KEY,
           0, &release_timeout), SUCCESS);
    int64_t join_timeout = -100000000ll;
    status("keyed-worker-join", NtWaitForSingleObject(worker, 0, &join_timeout), SUCCESS);
    eq("keyed-worker-joined", "completed", __atomic_load_n(&keyed_completed, __ATOMIC_ACQUIRE), 1);
    close_handle(worker); close_handle(ready); close_handle(b); close_handle(a);
    ++completed;
}

static void permanent_event_admission_case(void)
{
    /* BootExecute runs this source-built image in its own process. Disable the process
       token's privilege so the syscall, rather than the fixture's initial SYSTEM token,
       decides whether an unnamed OBJ_PERMANENT event may be created. */
    uint8_t was_enabled = 0;
    status("permanent-event-privilege-disable",
           RtlAdjustPrivilege(16, 0, 0, &was_enabled), SUCCESS);
    if (was_enabled > 1) fail();

    OBJECT_ATTRIBUTES oa = {sizeof(oa), 0, 0, 0x10, 0, 0};
    HANDLE denied = (HANDLE)SENTINEL;
    status("permanent-event-denied",
           NtCreateEvent(&denied, 0x001f0003, &oa, 0, 0),
           (NTSTATUS)0xc0000061u);
    eq("permanent-event-denied", "handle-unchanged", (uintptr_t)denied, SENTINEL);

    oa.Attributes = 0;
    HANDLE control = (HANDLE)SENTINEL;
    status("permanent-event-nonpermanent",
           NtCreateEvent(&control, 0x001f0003, &oa, 0, 0), SUCCESS);
    if (control == 0 || (uintptr_t)control == SENTINEL) fail();
    status("permanent-event-control-close", NtClose(control), SUCCESS);

    uint8_t disabled_state = 0xff;
    status("permanent-event-privilege-restore",
           RtlAdjustPrivilege(16, was_enabled, 0, &disabled_state), SUCCESS);
    eq("permanent-event-privilege-restore", "prior-state", disabled_state, 0);
    ++completed;
}

typedef struct { const char *create, *second, *local, *open, *write, *read; } PIPE_CASES;

/* `message` picks the pipe type and the read mode; everything else is the same for both. */
static void named_pipe_case(const char *path, uint32_t message, uint32_t instances,
                            uint32_t first_read, const PIPE_CASES *names)
{
    uint16_t units[128]; UNICODE_STRING name = string(path, units);
    OBJECT_ATTRIBUTES oa = attributes(0, &name);
    int64_t default_timeout = -10000000;
    IO_STATUS_BLOCK iosb = untouched(); HANDLE server = 0;
    status(names->create, NtCreateNamedPipeFile(&server, 0x0012019f, &oa, &iosb, 3, 2,
           SYNC_NONALERT, message, message, 0, instances, 0x200, 0x300, &default_timeout), SUCCESS);
    eq(names->create, "information", iosb.Information, 2);

    HANDLE second = (HANDLE)SENTINEL; iosb = untouched();
    NTSTATUS expected = instances == 1 ? (NTSTATUS)0xc00000abu : SUCCESS;
    status(names->second, NtCreateNamedPipeFile(&second, 0x0012019f, &oa, &iosb, 3, 3,
           SYNC_NONALERT, message, message, 0, instances, 0x200, 0x300, &default_timeout), expected);
    if (expected == SUCCESS) status(names->second, NtClose(second), SUCCESS);

    uint32_t local[10]; fill(local, sizeof(local), 0xab); iosb = untouched();
    status(names->local, NtQueryInformationFile(server, &iosb, local, sizeof(local), 24), SUCCESS);
    eq(names->local, "type", local[0], message);
    eq(names->local, "maximum-instances", local[2], instances);
    eq(names->local, "current-instances", local[3], 1);
    eq(names->local, "inbound-quota", local[4], 0x200);
    eq(names->local, "outbound-quota", local[6], 0x300);

    HANDLE client = 0; iosb = untouched();
    status(names->open, NtOpenFile(&client, 0x0012019f, &oa, &iosb, 3, SYNC_NONALERT), SUCCESS);
    iosb = untouched();
    status(names->write, NtWriteFile(client, 0, 0, 0, &iosb, (void *)payload, 2, 0, 0), SUCCESS);
    eq(names->write, "first-bytes", iosb.Information, 2);
    iosb = untouched();
    status(names->write, NtWriteFile(client, 0, 0, 0, &iosb, (void *)(payload + 2), 2, 0, 0), SUCCESS);
    eq(names->write, "second-bytes", iosb.Information, 2);

    unsigned char bytes[4]; fill(bytes, sizeof(bytes), 0); iosb = untouched();
    status(names->read, NtReadFile(server, 0, 0, 0, &iosb, bytes, 4, 0, 0), SUCCESS);
    eq(names->read, "information", iosb.Information, first_read);
    eq(names->read, "content", same(bytes, payload, first_read), 1);
    status(names->open, NtClose(client), SUCCESS);
    status(names->create, NtClose(server), SUCCESS);
}

static void named_pipe_cases(void)
{
    static const PIPE_CASES byte_names = {"pipe-byte-create", "pipe-byte-limit", "pipe-byte-local",
        "pipe-byte-client", "pipe-byte-write", "pipe-byte-read"};
    static const PIPE_CASES message_names = {"pipe-message-create", "pipe-message-second",
        "pipe-message-local", "pipe-message-client", "pipe-message-write", "pipe-message-read"};
    named_pipe_case("\\Device\\NamedPipe\\ntos-acceptance-byte", 0, 1, 4, &byte_names);
    named_pipe_case("\\Device\\NamedPipe\\ntos-acceptance-message", 1, 2, 2, &message_names);

    uint16_t units[128];
    UNICODE_STRING name = string("\\Device\\NamedPipe\\ntos-acceptance-refused", units);
    OBJECT_ATTRIBUTES oa = attributes(0, &name);
    int64_t default_timeout = -10000000;
    HANDLE refused = (HANDLE)SENTINEL; IO_STATUS_BLOCK iosb = untouched();
    status("pipe-bad-read-mode", NtCreateNamedPipeFile(&refused, 0x0012019f, &oa, &iosb, 3, 2,
           SYNC_NONALERT, 0, 2, 0, 1, 0x200, 0x200, &default_timeout), (NTSTATUS)0xc000000du);
    eq("pipe-bad-read-mode", "handle-unchanged", (uintptr_t)refused, SENTINEL);
    ++completed;
}

/* Self-relative descriptors with only a DACL: one grants nothing, one lets SYSTEM read. */
static const unsigned char deny_all[28] = {
    1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0,
    2, 0, 8, 0, 0, 0, 0, 0,
};
static const unsigned char system_reads[48] = {
    1, 0, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0,
    2, 0, 28, 0, 1, 0, 0, 0,
    0, 0, 20, 0, 0x89, 0x00, 0x12, 0x00, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0,
};

/* The pipe driver keeps the creator's descriptor and checks each client against it. */
static void pipe_security_case(void)
{
    int64_t default_timeout = -10000000;
    uint16_t units[128];
    UNICODE_STRING name = string("\\Device\\NamedPipe\\ntos-acceptance-denied", units);
    OBJECT_ATTRIBUTES oa = attributes(0, &name), client_oa = oa;
    oa.SecurityDescriptor = (void *)deny_all;
    HANDLE server = 0, client = (HANDLE)SENTINEL; IO_STATUS_BLOCK iosb = untouched();
    status("pipe-denied-create", NtCreateNamedPipeFile(&server, 0x0016019f, &oa, &iosb, 3, 2,
           SYNC_NONALERT, 0, 0, 0, 1, 0x200, 0x200, &default_timeout), SUCCESS);
    status("pipe-denied-client", NtOpenFile(&client, 0x0012019f, &client_oa, &iosb, 3,
           SYNC_NONALERT), ACCESS_DENIED);
    eq("pipe-denied-client", "handle-unchanged", (uintptr_t)client, SENTINEL);
    unsigned char descriptor[64]; uint32_t length = 0;
    fill(descriptor, sizeof(descriptor), 0xab);
    status("pipe-denied-length", NtQuerySecurityObject(server, 4, descriptor, 0, &length),
           (NTSTATUS)0xc0000023u);
    eq("pipe-denied-length", "length", length, sizeof(deny_all));
    eq("pipe-denied-length", "untouched", descriptor[0], 0xab);
    status("pipe-denied-query", NtQuerySecurityObject(server, 4, descriptor,
           sizeof(descriptor), &length), SUCCESS);
    eq("pipe-denied-query", "content", same(descriptor, deny_all, sizeof(deny_all)), 1);
    eq("pipe-denied-query", "tail-untouched", descriptor[sizeof(deny_all)], 0xab);
    /* The same pipe lets SYSTEM read once its DACL says so. */
    status("pipe-denied-set", NtSetSecurityObject(server, 4, (void *)system_reads), SUCCESS);
    status("pipe-denied-reopen", NtOpenFile(&client, 0x00120089, &client_oa, &iosb, 3,
           SYNC_NONALERT), SUCCESS);
    status("pipe-denied-reopen", NtClose(client), SUCCESS);
    status("pipe-denied-create", NtClose(server), SUCCESS);

    name = string("\\Device\\NamedPipe\\ntos-acceptance-read-only", units);
    oa.SecurityDescriptor = (void *)system_reads; iosb = untouched();
    status("pipe-reader-create", NtCreateNamedPipeFile(&server, 0x0012019f, &oa, &iosb, 3, 2,
           SYNC_NONALERT, 0, 0, 0, 1, 0x200, 0x200, &default_timeout), SUCCESS);
    status("pipe-reader-write", NtOpenFile(&client, 0x0012019f, &client_oa, &iosb, 3,
           SYNC_NONALERT), ACCESS_DENIED);
    status("pipe-reader-read", NtOpenFile(&client, 0x00120089, &client_oa, &iosb, 3,
           SYNC_NONALERT), SUCCESS);
    status("pipe-reader-read", NtClose(client), SUCCESS);
    status("pipe-reader-create", NtClose(server), SUCCESS);
    ++completed;
}

/* SECURITY_QUALITY_OF_SERVICE: how far a server may act as this client. */
typedef struct { uint32_t Length, Level; uint8_t Dynamic, EffectiveOnly; } CLIENT_QOS;
_Static_assert(sizeof(CLIENT_QOS) == 12, "AMD64 SECURITY_QUALITY_OF_SERVICE");

static NTSTATUS impersonate_token(HANDLE token)
{ return NtSetInformationThread(CURRENT_THREAD, 5, &token, sizeof(token)); }

/* Let the pipe's server act as its client, then report whose token its thread had. */
static void impersonated_client(HANDLE server, const char *name, uint32_t rid, uint32_t level)
{
    IO_STATUS_BLOCK iosb = untouched(); HANDLE token = 0;
    _Alignas(8) unsigned char user[64]; uint32_t length = 0, actual_level = UINT32_MAX;
    fill(user, sizeof(user), 0xab);
    NTSTATUS impersonated = NtFsControlFile(server, 0, 0, 0, &iosb, 0x0011001c, 0, 0, 0, 0);
    NTSTATUS opened = NtOpenThreadToken(CURRENT_THREAD, 8, 1, &token);
    /* Reports need the process's own identity again. */
    NTSTATUS reverted = impersonate_token(0);
    status(name, impersonated, SUCCESS);
    status(name, opened, SUCCESS);
    status(name, reverted, SUCCESS);
    status(name, NtQueryInformationToken(token, 1, user, sizeof(user), &length), SUCCESS);
    eq(name, "user-rid", u32(user + 16 + 8), rid);
    status(name, NtQueryInformationToken(token, 9, &actual_level, 4, &length), SUCCESS);
    eq(name, "level", actual_level, level);
    status(name, NtClose(token), SUCCESS);
}

/* A server gets the identity its client had, and no more of it than the client allows. */
static void pipe_impersonation_case(void)
{
    static uint8_t local_service[12] = {1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0};
    uint8_t was_enabled = 0, previous = 0;
    status("pipe-client-privilege", RtlAdjustPrivilege(2, 1, 0, &was_enabled), SUCCESS);
    CLIENT_QOS token_qos = {12, 2, 0, 0};
    OBJECT_ATTRIBUTES token_oa = attributes(0, 0);
    token_oa.SecurityQualityOfService = &token_qos;
    LUID authentication = {0x3e7, 0};
    int64_t expiration = INT64_MAX;
    TOKEN_USER_INPUT user = {local_service, 0, 0};
    TOKEN_GROUPS_EMPTY groups = {0, 0};
    TOKEN_PRIVILEGES_EMPTY privileges = {0};
    TOKEN_PRIMARY_GROUP_INPUT primary = {local_service};
    TOKEN_SOURCE_INPUT source = {{'N','t','o','s','T','e','s','t'}, {0x78a, 0}};
    HANDLE other = 0;
    status("pipe-client-token", NtCreateToken(&other, TOKEN_ALL_ACCESS, &token_oa, 2,
           &authentication, &expiration, &user, &groups, &privileges, 0, &primary, 0, &source), SUCCESS);
    status("pipe-client-privilege", RtlAdjustPrivilege(2, was_enabled, 0, &previous), SUCCESS);

    int64_t default_timeout = -10000000;
    uint16_t units[128];
    UNICODE_STRING name = string("\\Device\\NamedPipe\\ntos-acceptance-client", units);
    OBJECT_ATTRIBUTES oa = attributes(0, &name), client_oa = oa;
    HANDLE server = 0, client = 0, none = (HANDLE)SENTINEL; IO_STATUS_BLOCK iosb = untouched();
    unsigned char bytes[4];

    /* Without a quality of service the server follows whoever wrote last. */
    status("pipe-dynamic-create", NtCreateNamedPipeFile(&server, 0x0012019f, &oa, &iosb, 3, 2,
           SYNC_NONALERT, 0, 0, 0, 1, 0x200, 0x200, &default_timeout), SUCCESS);
    status("pipe-dynamic-open", NtOpenFile(&client, 0x0012019f, &client_oa, &iosb, 3,
           SYNC_NONALERT), SUCCESS);
    status("pipe-dynamic-early", NtFsControlFile(server, 0, 0, 0, &iosb, 0x0011001c, 0, 0, 0, 0),
           (NTSTATUS)0xc000010du);
    NTSTATUS assumed = impersonate_token(other);
    NTSTATUS written = NtWriteFile(client, 0, 0, 0, &iosb, (void *)payload, 4, 0, 0);
    NTSTATUS reverted = impersonate_token(0);
    status("pipe-dynamic-write", assumed, SUCCESS);
    status("pipe-dynamic-write", written, SUCCESS);
    status("pipe-dynamic-write", reverted, SUCCESS);
    status("pipe-dynamic-read", NtReadFile(server, 0, 0, 0, &iosb, bytes, 4, 0, 0), SUCCESS);
    impersonated_client(server, "pipe-dynamic-client", 19, 2);
    status("pipe-dynamic-reverted", NtOpenThreadToken(CURRENT_THREAD, 8, 1, &none),
           (NTSTATUS)0xc000007cu);
    status("pipe-dynamic-open", NtClose(client), SUCCESS);
    status("pipe-dynamic-create", NtClose(server), SUCCESS);
    status("pipe-client-token", NtClose(other), SUCCESS);

    /* A client that allows identification keeps the server from acting as it. */
    CLIENT_QOS identify = {12, 1, 0, 1};
    client_oa.SecurityQualityOfService = &identify;
    status("pipe-identify-create", NtCreateNamedPipeFile(&server, 0x0012019f, &oa, &iosb, 3, 2,
           SYNC_NONALERT, 0, 0, 0, 1, 0x200, 0x200, &default_timeout), SUCCESS);
    status("pipe-identify-open", NtOpenFile(&client, 0x0012019f, &client_oa, &iosb, 3,
           SYNC_NONALERT), SUCCESS);
    impersonated_client(server, "pipe-identify-client", 18, 1);
    status("pipe-identify-open", NtClose(client), SUCCESS);
    status("pipe-identify-create", NtClose(server), SUCCESS);
    ++completed;
}

/* A server that never waits: an empty mailslot answers IO_TIMEOUT at once. */
static void mailslot_case(void)
{
    uint16_t units[128];
    UNICODE_STRING name = string("\\Device\\MailSlot\\ntos-acceptance", units);
    OBJECT_ATTRIBUTES oa = attributes(0, &name);
    int64_t no_wait = 0; HANDLE server = 0; IO_STATUS_BLOCK iosb = untouched();
    status("mailslot-early-open", NtOpenFile(&server, 0x00120116, &oa, &iosb, 3,
           SYNC_NONALERT), (NTSTATUS)0xc0000034u);
    status("mailslot-create", NtCreateMailslotFile(&server, 0x80140000, &oa, &iosb,
           SYNC_NONALERT, 0, 0x40, &no_wait), SUCCESS);

    unsigned char bytes[8]; fill(bytes, sizeof(bytes), 0);
    status("mailslot-empty-read", NtReadFile(server, 0, 0, 0, &iosb, bytes, 8, 0, 0),
           (NTSTATUS)0xc00000b5u);
    uint32_t local[6]; fill(local, sizeof(local), 0xab);
    status("mailslot-query", NtQueryInformationFile(server, &iosb, local, sizeof(local), 26), SUCCESS);
    eq("mailslot-query", "maximum-message-size", local[0], 0x40);

    HANDLE client = 0;
    status("mailslot-client-open", NtOpenFile(&client, 0x00120116, &oa, &iosb, 3,
           SYNC_NONALERT), SUCCESS);
    status("mailslot-first-write", NtWriteFile(client, 0, 0, 0, &iosb, (void *)payload, 3, 0, 0), SUCCESS);
    status("mailslot-second-write", NtWriteFile(client, 0, 0, 0, &iosb, (void *)(payload + 3), 2, 0, 0), SUCCESS);
    status("mailslot-first-read", NtReadFile(server, 0, 0, 0, &iosb, bytes, 8, 0, 0), SUCCESS);
    eq("mailslot-first-read", "information", iosb.Information, 3);
    eq("mailslot-first-read", "content", same(bytes, payload, 3), 1);
    status("mailslot-second-read", NtReadFile(server, 0, 0, 0, &iosb, bytes, 8, 0, 0), SUCCESS);
    eq("mailslot-second-read", "information", iosb.Information, 2);
    eq("mailslot-second-read", "content", same(bytes, payload + 3, 2), 1);
    status("mailslot-client-close", NtClose(client), SUCCESS);
    status("mailslot-server-close", NtClose(server), SUCCESS);
    ++completed;
}

/* An ICMP echo's reply points at the echoed data inside the caller's own buffer. The transport
   computes that pointer from Irp->UserBuffer, so the driver must see the client's address there. */
static void icmp_echo_case(void)
{
    struct { uint32_t address, timeout; uint16_t data_offset, data_size; uint8_t options[8];
             unsigned char data[16]; } request;
    struct { uint32_t address, status, round_trip; uint16_t data_size, replies;
             unsigned char *data; uint8_t options[16]; unsigned char tail[64]; } reply;
    _Static_assert(sizeof(request) == 36 && offsetof(__typeof__(reply), tail) == 40, "ICMP layout");
    uint16_t units[128];
    UNICODE_STRING name = string("\\Device\\Ip", units);
    OBJECT_ATTRIBUTES oa = attributes(0, &name);
    HANDLE transport = 0; IO_STATUS_BLOCK iosb = untouched();
    status("icmp-open", NtCreateFile(&transport, 0x20000000u | SYNC, &oa, &iosb, 0, 0x80, 3, 3,
           SYNC_NONALERT, 0, 0), SUCCESS);
    fill(&request, sizeof(request), 0); fill(&reply, sizeof(reply), 0);
    request.address = 0x0100007fu; request.timeout = 4000;
    request.data_offset = 20; request.data_size = sizeof(request.data);
    __builtin_memcpy(request.data, payload, sizeof(payload));
    status("icmp-echo", NtDeviceIoControlFile(transport, 0, 0, 0, &iosb, 0x00120000u,
           &request, sizeof(request), &reply, sizeof(reply)), SUCCESS);
    eq("icmp-echo", "replies", reply.replies, 1);
    eq("icmp-echo", "reply-status", reply.status, 0);
    eq("icmp-echo", "data-size", reply.data_size, sizeof(payload));
    const uintptr_t start = (uintptr_t)&reply, data = (uintptr_t)reply.data;
    const int inside = data >= start && data <= start + sizeof(reply) - sizeof(payload);
    eq("icmp-echo", "data-in-caller-buffer", inside, 1);
    eq("icmp-echo", "content", inside && same(reply.data, payload, sizeof(payload)), 1);
    status("icmp-close", NtClose(transport), SUCCESS);
    ++completed;
}

static void *watch_context;
static IO_STATUS_BLOCK *watch_iosb;
static void watch_completed(void *context, IO_STATUS_BLOCK *iosb, uint32_t reserved)
{ (void)reserved; watch_context = context; watch_iosb = iosb; }

static uint8_t watch_changes[0x1000] __attribute__((aligned(8)));
static IO_STATUS_BLOCK watch_result;

static void watch_start(const char *name, HANDLE folder)
{
    watch_context = 0; watch_iosb = 0;
    watch_result = (IO_STATUS_BLOCK){0x103, 0};
    status(name, NtNotifyChangeDirectoryFile(folder, 0, (void *)watch_completed, watch_changes,
           &watch_result, watch_changes, sizeof(watch_changes), 0x4fu, 0), (NTSTATUS)0x103);
}

/* Wait for the completion routine. An action of zero expects a result without a change. */
static void watch_finish(const char *name, HANDLE never, uint32_t result, uint32_t action,
                         const UNICODE_STRING *child)
{
    int64_t limit = -100000000;
    status(name, NtWaitForSingleObject(never, 1, &limit), (NTSTATUS)0xc0);
    eq(name, "context", watch_context == watch_changes && watch_iosb == &watch_result, 1);
    eq(name, "iosb-status", (uint32_t)watch_result.Status, result);
    eq(name, "information", watch_result.Information, action ? 12u + child->Length : 0);
    if (!action) return;
    eq(name, "action", u32(watch_changes + 4), action);
    eq(name, "name", u32(watch_changes + 8) == child->Length &&
       same(watch_changes + 12, child->Buffer, child->Length), 1);
}

/* The shell's directory watcher: an asynchronous handle, a completion routine and no event.
   ReadDirectoryChangesW asks for the active activation context before the native call. */
static void directory_watch_case(void)
{
    struct { void *context; uint32_t flags, padding; } active = {(void *)SENTINEL, 1, 0};
    status("watch-activation-context", RtlQueryInformationActivationContext(1, 0, 0, 1,
           &active, sizeof(active), 0), SUCCESS);
    uint16_t folder_units[128], child_units[128];
    UNICODE_STRING folder_name = string("\\SystemRoot\\Fonts", folder_units);
    UNICODE_STRING child_name = string("ntos-watch.tmp", child_units);
    OBJECT_ATTRIBUTES folder_attrs = attributes(0, &folder_name);
    HANDLE folder = 0, child = 0, never = 0; IO_STATUS_BLOCK iosb = untouched();
    status("watch-open", NtOpenFile(&folder, 1u | 0x80u | SYNC, &folder_attrs, &iosb, 7,
           0x4000u), SUCCESS);
    status("watch-event", NtCreateEvent(&never, 0x001f0003u, 0, 0, 0), SUCCESS);
    watch_start("watch-start", folder);
    OBJECT_ATTRIBUTES child_attrs = attributes(folder, &child_name);
    status("watch-create", NtCreateFile(&child, 0x00010081u | SYNC, &child_attrs, &iosb, 0, 0x80,
           7, 2, NON_DIRECTORY | SYNC_NONALERT | DELETE_ON_CLOSE, 0, 0), SUCCESS);
    watch_finish("watch-added", never, 0, 1, &child_name);
    watch_start("watch-again", folder);
    close_handle(child);
    watch_finish("watch-removed", never, 0, 2, &child_name);
    /* Closing the folder ends its waiting request with STATUS_NOTIFY_CLEANUP. */
    watch_start("watch-last", folder);
    close_handle(folder);
    watch_finish("watch-closed", never, 0x10b, 0, 0);
    close_handle(never);
    ++completed;
}

/* SMSS launches this source-built image through BootExecute. Its SYSTEM process token owns
   SeCreateTokenPrivilege; enable it only for these real public ntdll calls. The inputs are the
   minimal valid primary Token shape that NtCreateToken captures, with no test-only syscall. */
static NTSTATUS create_named_token(HANDLE *out, OBJECT_ATTRIBUTES *oa)
{
    static uint8_t system_sid[12] = {1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0};
    LUID authentication = {0x3e7, 0};
    int64_t expiration = INT64_MAX;
    TOKEN_USER_INPUT user = {system_sid, 0, 0};
    TOKEN_GROUPS_EMPTY groups = {0, 0};
    TOKEN_PRIVILEGES_EMPTY privileges = {0};
    TOKEN_PRIMARY_GROUP_INPUT primary = {system_sid};
    TOKEN_SOURCE_INPUT source = {{'N','t','o','s','T','e','s','t'}, {0x789, 0}};
    return NtCreateToken(out, TOKEN_ALL_ACCESS, oa, 1, &authentication, &expiration,
                         &user, &groups, &privileges, 0, &primary, 0, &source);
}

static void token_name(HANDLE token, const UNICODE_STRING *expected, const char *case_name)
{
    TOKEN_NAME_OUTPUT output; uint32_t used = 0;
    fill(&output, sizeof(output), 0);
    status(case_name, NtQueryObject(token, 1, &output, sizeof(output), &used), SUCCESS);
    eq(case_name, "name-length", output.Name.Length, expected->Length);
    eq(case_name, "name-equal",
       output.Name.Buffer == output.Text &&
       same(output.Name.Buffer, expected->Buffer, expected->Length), 1);
    eq(case_name, "name-extent", used >= 16u + expected->Length + 2u &&
       used <= sizeof(output), 1);
}

static void token_permanent_flag(HANDLE token, uint32_t expected, const char *case_name)
{
    uint8_t output[56] = {0}; uint32_t used = 0;
    status(case_name, NtQueryObject(token, 0, output, sizeof(output), &used), SUCCESS);
    eq(case_name, "permanent", u32(output) & OBJ_PERMANENT, expected);
    eq(case_name, "basic-size", used, sizeof(output));
}

static void named_token_case(void)
{
    uint8_t create_was_enabled = 0, permanent_was_enabled = 0;
    status("token-create-privilege", RtlAdjustPrivilege(2, 1, 0, &create_was_enabled), SUCCESS);
    status("token-permanent-privilege", RtlAdjustPrivilege(16, 1, 0, &permanent_was_enabled), SUCCESS);

    uint16_t temp_units[128], permanent_units[128];
    UNICODE_STRING temp_name = string("\\NtosTokenAcceptanceTemp", temp_units);
    UNICODE_STRING permanent_name = string("\\NtosTokenAcceptancePermanent", permanent_units);
    OBJECT_ATTRIBUTES temp = attributes(0, &temp_name);
    OBJECT_ATTRIBUTES permanent = attributes(0, &permanent_name);
    HANDLE first = (HANDLE)SENTINEL, second = (HANDLE)SENTINEL, fresh = (HANDLE)SENTINEL;

    status("token-temp-create", create_named_token(&first, &temp), SUCCESS);
    eq("token-temp-create", "handle-published", first != 0 && (uintptr_t)first != SENTINEL, 1);
    token_name(first, &temp_name, "token-temp-query");
    HANDLE refused = (HANDLE)SENTINEL;
    status("token-temp-collision", create_named_token(&refused, &temp), (NTSTATUS)0xc0000035u);
    eq("token-temp-collision", "handle-unchanged", (uintptr_t)refused, SENTINEL);
    temp.Attributes |= OBJ_OPENIF;
    status("token-temp-openif", create_named_token(&second, &temp), (NTSTATUS)0x40000000u);
    eq("token-temp-openif", "distinct-handle", second != 0 && second != first &&
       (uintptr_t)second != SENTINEL, 1);
    token_name(second, &temp_name, "token-temp-openif-query");
    status("token-temp-first-close", NtClose(first), SUCCESS);
    temp.Attributes &= ~OBJ_OPENIF;
    refused = (HANDLE)SENTINEL;
    status("token-temp-still-named", create_named_token(&refused, &temp), (NTSTATUS)0xc0000035u);
    eq("token-temp-still-named", "handle-unchanged", (uintptr_t)refused, SENTINEL);
    status("token-temp-last-close", NtClose(second), SUCCESS);
    status("token-temp-recreate", create_named_token(&fresh, &temp), SUCCESS);
    eq("token-temp-recreate", "handle-published", fresh != 0 && (uintptr_t)fresh != SENTINEL, 1);
    token_name(fresh, &temp_name, "token-temp-recreated-query");
    status("token-temp-recreated-close", NtClose(fresh), SUCCESS);

    permanent.Attributes |= OBJ_PERMANENT;
    first = (HANDLE)SENTINEL;
    status("token-permanent-create", create_named_token(&first, &permanent), SUCCESS);
    eq("token-permanent-create", "handle-published", first != 0 && (uintptr_t)first != SENTINEL, 1);
    status("token-permanent-zero-close", NtClose(first), SUCCESS);
    permanent.Attributes = OBJ_OPENIF;
    second = (HANDLE)SENTINEL;
    status("token-permanent-reopen", create_named_token(&second, &permanent), (NTSTATUS)0x40000000u);
    eq("token-permanent-reopen", "handle-published", second != 0 && (uintptr_t)second != SENTINEL, 1);
    token_name(second, &permanent_name, "token-permanent-query");
    token_permanent_flag(second, OBJ_PERMANENT, "token-permanent-basic");
    status("token-make-temporary", NtMakeTemporaryObject(second), SUCCESS);
    token_permanent_flag(second, 0, "token-temporary-basic");
    status("token-temporary-last-close", NtClose(second), SUCCESS);
    permanent.Attributes = 0;
    fresh = (HANDLE)SENTINEL;
    status("token-permanent-recreate", create_named_token(&fresh, &permanent), SUCCESS);
    eq("token-permanent-recreate", "handle-published", fresh != 0 && (uintptr_t)fresh != SENTINEL, 1);
    status("token-make-permanent", NtMakePermanentObject(fresh), SUCCESS);
    token_permanent_flag(fresh, OBJ_PERMANENT, "token-remade-basic");
    status("token-remade-close", NtClose(fresh), SUCCESS);
    permanent.Attributes = OBJ_OPENIF;
    second = (HANDLE)SENTINEL;
    status("token-remade-reopen", create_named_token(&second, &permanent), (NTSTATUS)0x40000000u);
    eq("token-remade-reopen", "handle-published", second != 0 && (uintptr_t)second != SENTINEL, 1);
    status("token-remade-temporary", NtMakeTemporaryObject(second), SUCCESS);
    status("token-remade-last-close", NtClose(second), SUCCESS);
    permanent.Attributes = 0;
    fresh = (HANDLE)SENTINEL;
    status("token-remade-recreate", create_named_token(&fresh, &permanent), SUCCESS);
    eq("token-remade-recreate", "handle-published", fresh != 0 && (uintptr_t)fresh != SENTINEL, 1);
    status("token-remade-recreated-close", NtClose(fresh), SUCCESS);

    uint8_t previous = 0xff;
    status("token-permanent-privilege-restore",
           RtlAdjustPrivilege(16, permanent_was_enabled, 0, &previous), SUCCESS);
    eq("token-permanent-privilege-restore", "prior-state", previous, 1);
    status("token-create-privilege-restore",
           RtlAdjustPrivilege(2, create_was_enabled, 0, &previous), SUCCESS);
    eq("token-create-privilege-restore", "prior-state", previous, 1);
    ++completed;
}

/* What GetFinalPathNameByHandle and QueryDosDevice do: a File handle's NT name starts with its
   volume's device, the mount manager turns that device into a drive letter, and the mount
   manager's own Volume{...} link in \?? leads to the same device. */
static void drive_letter_case(void)
{
    uint16_t units[128];
    UNICODE_STRING path = string("\\SystemRoot\\Fonts", units);
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    HANDLE folder = 0, manager = 0, directory = 0, link = 0;
    IO_STATUS_BLOCK iosb = untouched(); uint32_t used = 0;
    struct { UNICODE_STRING name; uint16_t text[256]; } object;
    status("drive-letter-folder", NtOpenFile(&folder, 0x80 | SYNC, &oa, &iosb, 7,
           DIRECTORY | SYNC_NONALERT), SUCCESS);
    status("drive-letter-name", NtQueryObject(folder, 1, &object, sizeof(object), &used), SUCCESS);
    /* The device is the first two components: "\Device\<volume>". */
    size_t device_units = 0, total = object.name.Length / 2;
    for (unsigned separators = 0; device_units != total; ++device_units)
        if (object.name.Buffer[device_units] == '\\' && ++separators == 3) break;
    eq("drive-letter-name", "has-path-after-device", device_units != 0 && device_units != total, 1);

    path = string("\\Device\\MountPointManager", units);
    status("mount-manager-open", NtOpenFile(&manager, 0x80 | SYNC, &oa, &iosb, 3,
           NON_DIRECTORY | SYNC_NONALERT), SUCCESS);
    struct { uint16_t bytes, name[127]; } target;
    struct { uint32_t bytes; uint16_t text[126]; } paths;
    if (device_units > 127) fail();
    target.bytes = (uint16_t)(device_units * 2);
    for (size_t i = 0; i != device_units; ++i) target.name[i] = object.name.Buffer[i];
    /* IOCTL_MOUNTMGR_QUERY_DOS_VOLUME_PATH; the answer is one string "X:" and the list's end.
       NT assigns letters before it starts the first process, so the first answer has one. */
    fill(&paths, sizeof(paths), 0);
    status("drive-letter-query", NtDeviceIoControlFile(manager, 0, 0, 0, &iosb, 0x006d0030u,
           &target, 2 + target.bytes, &paths, sizeof(paths)), SUCCESS);
    eq("drive-letter-query", "list-bytes", paths.bytes, 8);
    eq("drive-letter-query", "information", iosb.Information, 12);
    eq("drive-letter-query", "letter", paths.text[0] >= 'A' && paths.text[0] <= 'Z', 1);
    eq("drive-letter-query", "colon", paths.text[1], ':');
    status("mount-manager-close", NtClose(manager), SUCCESS);

    path = string("\\??", units);
    status("dos-devices-open", NtOpenDirectoryObject(&directory, 1, &oa), SUCCESS);
    static const char prefix[] = "Volume{", type[] = "SymbolicLink";
    struct { UNICODE_STRING name, type; uint16_t text[256]; } entry;
    uint32_t context = 0, volumes = 0, matching = 0;
    for (uint8_t restart = 1;; restart = 0) {
        NTSTATUS listed = NtQueryDirectoryObject(directory, &entry, sizeof(entry), 1, restart,
                                                 &context, &used);
        if (listed != SUCCESS) {
            status("dos-devices-end", listed, (NTSTATUS)0x8000001au);
            break;
        }
        int is_volume = entry.name.Length >= (sizeof(prefix) - 1) * 2;
        for (unsigned i = 0; is_volume && i != sizeof(prefix) - 1; ++i)
            is_volume = entry.name.Buffer[i] == (uint8_t)prefix[i];
        if (!is_volume) continue;
        ++volumes;
        if (!name_ends_with((const unsigned char *)entry.type.Buffer, entry.type.Length, type)) fail();
        OBJECT_ATTRIBUTES volume = attributes(directory, &entry.name);
        uint16_t leads_to[128]; UNICODE_STRING destination = {0, sizeof(leads_to), leads_to};
        /* How many volumes there are is up to the disk, so only a refusal is reported here. */
        NTSTATUS refused = NtOpenSymbolicLinkObject(&link, 1, &volume);
        if (refused != SUCCESS) status("volume-link-open", refused, SUCCESS);
        refused = NtQuerySymbolicLinkObject(link, &destination, 0);
        if (refused != SUCCESS) status("volume-link-query", refused, SUCCESS);
        if (NtClose(link) != SUCCESS) fail();
        matching += destination.Length == target.bytes &&
                    same(leads_to, target.name, target.bytes);
    }
    eq("volume-links", "listed", volumes != 0, 1);
    eq("volume-links", "to-the-system-volume", matching, 1);
    status("dos-devices-close", NtClose(directory), SUCCESS);
    status("drive-letter-folder-close", NtClose(folder), SUCCESS);
    ++completed;
}

/* How often a directory lists `name`; another type than `type` stops the test. */
static uint32_t listed_objects(const char *directory_path, const char *name, uint32_t name_units,
                               const char *type)
{
    uint16_t units[32]; UNICODE_STRING path = string(directory_path, units);
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    struct { UNICODE_STRING name, type; uint16_t text[256]; } entry;
    HANDLE directory = 0; uint32_t context = 0, used = 0, count = 0;
    if (NtOpenDirectoryObject(&directory, 1, &oa) != SUCCESS) fail();
    for (uint8_t restart = 1;; restart = 0) {
        NTSTATUS listed = NtQueryDirectoryObject(directory, &entry, sizeof(entry), 1, restart,
                                                 &context, &used);
        if (listed == (NTSTATUS)0x8000001au) break;
        if (listed != SUCCESS) fail();
        if (entry.name.Length != name_units * 2) continue;
        uint32_t i = 0;
        while (i != name_units && entry.name.Buffer[i] == (uint8_t)name[i]) ++i;
        if (i != name_units) continue;
        if (!name_ends_with((const unsigned char *)entry.type.Buffer, entry.type.Length, type)) fail();
        ++count;
    }
    if (NtClose(directory) != SUCCESS) fail();
    return count;
}
/* Drivers and devices are objects of the namespace: this is where the service manager looks for
   a running driver. The named pipe cases above used this driver and its device. */
static void inheritable(const char *name, NTSTATUS created, HANDLE handle, uint32_t expected)
{
    uint8_t flags[2] = {0xff, 0xff}; /* Inherit, ProtectFromClose */
    status(name, created, SUCCESS);
    status(name, NtQueryObject(handle, 4, flags, sizeof(flags), 0), SUCCESS);
    eq(name, "inherit", flags[0], expected);
    eq(name, "protect", flags[1], 0);
    (void)NtClose(handle);
}

/* A handle has the OBJ_INHERIT of the request that made it, whatever the object. */
static void inherit_attribute(void)
{
    HANDLE handle = 0; uint16_t units[64]; IO_STATUS_BLOCK iosb; NTSTATUS made;
    OBJECT_ATTRIBUTES plain = attributes(0, 0), inherit = plain;
    inherit.Attributes = 2;
    made = NtCreateEvent(&handle, 0x001f0003, &plain, 0, 0); inheritable("inherit-none", made, handle, 0);
    made = NtCreateEvent(&handle, 0x001f0003, &inherit, 0, 0); inheritable("inherit-event", made, handle, 1);
    made = NtCreateSemaphore(&handle, 0x001f0003, &inherit, 0, 1); inheritable("inherit-semaphore", made, handle, 1);
    made = NtCreateMutant(&handle, 0x001f0001, &inherit, 0); inheritable("inherit-mutant", made, handle, 1);
    made = NtCreateTimer(&handle, 0x001f0003, &inherit, 0); inheritable("inherit-timer", made, handle, 1);
    made = NtCreateIoCompletion(&handle, 0x001f0003, &inherit, 0); inheritable("inherit-port", made, handle, 1);
    made = NtCreateJobObject(&handle, 0x001f001f, &inherit); inheritable("inherit-job", made, handle, 1);
    UNICODE_STRING path = string("\\SystemRoot\\System32\\ntdll.dll", units);
    OBJECT_ATTRIBUTES file = attributes(0, &path);
    made = NtOpenFile(&handle, 0x00100080, &file, &iosb, 7, SYNC_NONALERT); inheritable("inherit-file-none", made, handle, 0);
    file.Attributes |= 2;
    made = NtOpenFile(&handle, 0x00100080, &file, &iosb, 7, SYNC_NONALERT); inheritable("inherit-file", made, handle, 1);
}

static void io_object_case(void)
{
    inherit_attribute();
    eq("driver-object", "listed", listed_objects("\\FileSystem", "Npfs", 4, "Driver"), 1);
    eq("device-object", "listed", listed_objects("\\Device", "NamedPipe", 9, "Device"), 1);
    eq("absent-driver", "listed", listed_objects("\\Driver", "Npfs", 4, "Driver"), 0);
    ++completed;
}

/* A thread's base priority is asked for and reported as an increment over its process's base,
   and a priority class moves the process and its threads. */
static void priority_state(const char *name, int32_t process_base, int32_t increment, int32_t priority)
{
    PROCESS_BASIC_INFORMATION process = {0}; THREAD_BASIC_INFORMATION thread = {0}; uint32_t used = 0;
    status(name, NtQueryInformationProcess(CURRENT_PROCESS, 0, &process, sizeof(process), &used), SUCCESS);
    eq(name, "process-base", (uint32_t)process.BasePriority, (uint32_t)process_base);
    status(name, NtQueryInformationThread(CURRENT_THREAD, 0, &thread, sizeof(thread), &used), SUCCESS);
    eq(name, "increment", (uint32_t)thread.BasePriority, (uint32_t)increment);
    eq(name, "priority", (uint32_t)thread.Priority, (uint32_t)priority);
}
static void thread_base(const char *name, int32_t increment, NTSTATUS expected)
{ status(name, NtSetInformationThread(CURRENT_THREAD, 3, &increment, sizeof(increment)), expected); }
static void process_class(const char *name, uint8_t priority_class)
{
    uint8_t value[2] = {0, priority_class}; /* Foreground, PriorityClass */
    status(name, NtSetInformationProcess(CURRENT_PROCESS, 18, value, sizeof(value)), SUCCESS);
}
static void priority_case(void)
{
    uint32_t no_boost = 1, boost_off = 0, processor = 64; /* MAXIMUM_PROCESSORS only asks */
    status("priority-boost-off", NtSetInformationThread(CURRENT_THREAD, 14, &no_boost,
           sizeof(no_boost)), SUCCESS);
    status("priority-boost-query", NtQueryInformationThread(CURRENT_THREAD, 14, &boost_off,
           sizeof(boost_off), 0), SUCCESS);
    eq("priority-boost-query", "disabled", boost_off, 1);
    status("priority-ideal-ask", NtSetInformationThread(CURRENT_THREAD, 13, &processor,
           sizeof(processor)), SUCCESS); /* the previous one: 0 */
    processor = 65;
    status("priority-ideal-refuse", NtSetInformationThread(CURRENT_THREAD, 13, &processor,
           sizeof(processor)), (NTSTATUS)0xc000000du);
    process_class("priority-normal", 2); thread_base("priority-zero", 0, SUCCESS);
    priority_state("priority-start", 8, 0, 8);
    thread_base("priority-raise", 2, SUCCESS); priority_state("priority-raised", 8, 2, 10);
    thread_base("priority-refuse", 3, (NTSTATUS)0xc000000du);
    thread_base("priority-critical", 16, SUCCESS); priority_state("priority-saturated", 8, 16, 15);
    thread_base("priority-reset", 0, SUCCESS); priority_state("priority-plain", 8, 0, 8);
    process_class("priority-high", 3); priority_state("priority-high-class", 13, 0, 13);
    process_class("priority-back", 2); priority_state("priority-end", 8, 0, 8);
    ++completed;
}

/* NtApphelpCacheControl: SMSS runs this image as Local System, so it may add images. */
static NTSTATUS shim_cache(uint32_t service, UNICODE_STRING *image, HANDLE file)
{
    struct { UNICODE_STRING Image; HANDLE File; } lookup;
    lookup.Image = *image; lookup.File = file;
    return NtApphelpCacheControl(service, &lookup);
}

static void shim_cache_case(void)
{
    const HANDLE no_file = (HANDLE)(intptr_t)-1;
    uint16_t units[64], upper_units[64]; HANDLE file = 0; IO_STATUS_BLOCK iosb;
    UNICODE_STRING image = string("\\SystemRoot\\System32\\ntdll.dll", units);
    UNICODE_STRING upper = string("\\SYSTEMROOT\\SYSTEM32\\NTDLL.DLL", upper_units);
    UNICODE_STRING nothing = image;
    OBJECT_ATTRIBUTES image_attrs = attributes(0, &image);
    nothing.Length = 0;
    status("shim-open", NtOpenFile(&file, 0x81 | SYNC, &image_attrs, &iosb, 7,
           NON_DIRECTORY | SYNC_NONALERT), SUCCESS);
    status("shim-no-data", NtApphelpCacheControl(0, 0), BAD_PARAMETER);
    status("shim-no-name", shim_cache(0, &nothing, no_file), BAD_PARAMETER);
    status("shim-bad-service", shim_cache(999, &image, no_file), BAD_PARAMETER);
    status("shim-flush", NtApphelpCacheControl(3, 0), SUCCESS);
    status("shim-unknown", shim_cache(0, &image, no_file), NOT_FOUND);
    /* An image that was added without a file does not match one. */
    status("shim-add-name", shim_cache(2, &image, no_file), SUCCESS);
    status("shim-find-name", shim_cache(0, &upper, no_file), SUCCESS);
    status("shim-other-file", shim_cache(0, &image, file), NOT_FOUND);
    status("shim-dropped", shim_cache(0, &image, no_file), NOT_FOUND);
    status("shim-add-file", shim_cache(2, &image, file), SUCCESS);
    status("shim-find-file", shim_cache(0, &upper, file), SUCCESS);
    /* The registry keeps it over a flush. */
    status("shim-write", NtApphelpCacheControl(0x101, 0), SUCCESS);
    status("shim-flush-again", NtApphelpCacheControl(3, 0), SUCCESS);
    status("shim-flushed", shim_cache(0, &image, no_file), NOT_FOUND);
    status("shim-read", NtApphelpCacheControl(0x100, 0), SUCCESS);
    status("shim-read-back", shim_cache(0, &image, file), SUCCESS);
    status("shim-dump", NtApphelpCacheControl(4, 0), SUCCESS);
    status("shim-bad-file", shim_cache(0, &image, 0), NOT_FOUND);
    status("shim-add-again", shim_cache(2, &image, file), SUCCESS);
    status("shim-remove", shim_cache(1, &upper, no_file), SUCCESS);
    status("shim-removed", shim_cache(1, &image, no_file), NOT_FOUND);
    status("shim-write-empty", NtApphelpCacheControl(0x101, 0), SUCCESS);
    status("shim-close", NtClose(file), SUCCESS);
    ++completed;
}

/* The child is this image. Its only thread starts suspended and never runs. */
static void process_suspend_case(void)
{
    uint16_t units[64]; void *parameters = 0; uint32_t previous = 0; HANDLE query_only = 0;
    RTL_USER_PROCESS_INFORMATION child = {0};
    UNICODE_STRING image = string("\\SystemRoot\\System32\\file_acceptance.exe", units);
    child.Size = sizeof(child);
    NTSTATUS created = RtlCreateProcessParameters(&parameters, &image, 0, 0, &image, 0, 0, 0, 0, 0);
    if (created == SUCCESS) {
        created = RtlCreateUserProcess(&image, 0x40, parameters, 0, 0, 0, 0, 0, 0, &child);
        (void)RtlDestroyProcessParameters(parameters);
    }
    status("child-create", created, SUCCESS);
    status("child-suspend", NtSuspendProcess(child.Process), SUCCESS);
    status("child-suspend-again", NtSuspendProcess(child.Process), SUCCESS);
    status("child-resume", NtResumeProcess(child.Process), SUCCESS);
    status("child-thread", NtSuspendThread(child.Thread, &previous), SUCCESS);
    eq("child-thread", "previous", previous, 2);
    status("child-query-handle", NtDuplicateObject(CURRENT_PROCESS, child.Process, CURRENT_PROCESS,
           &query_only, 0x400, 0, 0), SUCCESS);
    status("child-no-access", NtSuspendProcess(query_only), (NTSTATUS)0xc0000022u);
    status("child-resume-no-access", NtResumeProcess(query_only), (NTSTATUS)0xc0000022u);
    status("child-no-handle", NtSuspendProcess(0), (NTSTATUS)0xc0000008u);
    status("child-end", NtTerminateProcess(child.Process, SUCCESS), SUCCESS);
    status("child-wait", NtWaitForSingleObject(child.Process, 0, 0), SUCCESS);
    status("child-ended", NtSuspendProcess(child.Process), (NTSTATUS)0xc000010au);
    status("child-resume-ended", NtResumeProcess(child.Process), (NTSTATUS)0xc000010au);
    (void)NtClose(query_only); (void)NtClose(child.Thread); (void)NtClose(child.Process);
    ++completed;
}

/* The registers of another thread, as its own code sees them. */
typedef struct { _Alignas(16) unsigned char Bytes[0x4d0]; } CONTEXT;
#define CONTEXT_FULL 0x0010000bu
enum { CONTEXT_FLAGS = 0x30, CONTEXT_RAX = 0x78, CONTEXT_RCX = 0x80, CONTEXT_RDX = 0x88,
       CONTEXT_RSP = 0x98, CONTEXT_R12 = 0xd8, CONTEXT_RIP = 0xf8 };
static uint64_t *reg(CONTEXT *context, size_t offset) { return (uint64_t *)(context->Bytes + offset); }
static NTSTATUS get_context(HANDLE thread, CONTEXT *context)
{
    fill(context, sizeof(*context), 0);
    *(uint32_t *)(context->Bytes + CONTEXT_FLAGS) = CONTEXT_FULL;
    return NtGetContextThread(thread, context);
}

/* A handler that continues gives back everything the fault interrupted: also the flags and the
   registers that a call would not keep. */
static int32_t skip_fault(void **pointers)
{
    const uint32_t *record = pointers[0]; CONTEXT *context = pointers[1];
    if (record[0] != 0xc000001du) return 0; /* EXCEPTION_CONTINUE_SEARCH */
    *reg(context, CONTEXT_RIP) += 2;
    return -1; /* EXCEPTION_CONTINUE_EXECUTION */
}
static void continued_fault(void)
{
    uint64_t value = 0x1122334455667788ull, kept = 0; uint8_t carry = 0;
    void *handler = RtlAddVectoredExceptionHandler(1, (void *)skip_fault);
    eq("continued-fault", "handler", handler != 0, 1);
    __asm__ volatile("movq %2, %%xmm1\n\tstc\n\tud2\n\tsetc %1\n\tmovq %%xmm1, %0"
                     : "=r"(kept), "=q"(carry) : "r"(value) : "xmm1", "cc", "memory");
    eq("continued-fault", "carry", carry, 1);
    eq("continued-fault", "xmm1", kept == value, 1);
    eq("continued-fault", "removed", RtlRemoveVectoredExceptionHandler(handler) != 0, 1);
}

/* The first thread of a child starts where, and on the stack, its creator said. */
static void child_context(void)
{
    uint16_t units[64]; void *parameters = 0; CONTEXT context;
    RTL_USER_PROCESS_INFORMATION child = {0};
    UNICODE_STRING image = string("\\SystemRoot\\System32\\file_acceptance.exe", units);
    child.Size = sizeof(child);
    NTSTATUS created = RtlCreateProcessParameters(&parameters, &image, 0, 0, &image, 0, 0, 0, 0, 0);
    if (created == SUCCESS) {
        created = RtlCreateUserProcess(&image, 0x40, parameters, 0, 0, 0, 0, 0, 0, &child);
        (void)RtlDestroyProcessParameters(parameters);
    }
    status("context-child-create", created, SUCCESS);
    PROCESS_BASIC_INFORMATION process = {0}; THREAD_BASIC_INFORMATION thread = {0};
    uint64_t tib[3] = {0, 0, 0};
    status("context-child-process", NtQueryInformationProcess(child.Process, 0, &process,
           sizeof(process), 0), SUCCESS);
    status("context-child-thread", NtQueryInformationThread(child.Thread, 0, &thread,
           sizeof(thread), 0), SUCCESS);
    status("context-child-teb", NtReadVirtualMemory(child.Process, thread.TebBaseAddress, tib,
           sizeof(tib), 0), SUCCESS);
    status("context-child-get", get_context(child.Thread, &context), SUCCESS);
    eq("context-child", "rip", *reg(&context, CONTEXT_RIP) == (uintptr_t)RtlUserThreadStart, 1);
    eq("context-child", "entry", *reg(&context, CONTEXT_RCX) == child.ImageInformation[0], 1);
    eq("context-child", "peb", *reg(&context, CONTEXT_RDX) == (uintptr_t)process.PebBaseAddress, 1);
    eq("context-child", "stack", *reg(&context, CONTEXT_RSP) < tib[1]
       && *reg(&context, CONTEXT_RSP) >= tib[2] && tib[1] - *reg(&context, CONTEXT_RSP) < 0x100, 1);
    *reg(&context, CONTEXT_RIP) = (uintptr_t)RtlExitUserThread;
    *reg(&context, CONTEXT_RCX) = 0x123;
    status("context-child-set", NtSetContextThread(child.Thread, &context), SUCCESS);
    status("context-child-again", get_context(child.Thread, &context), SUCCESS);
    eq("context-child-again", "rcx", *reg(&context, CONTEXT_RCX), 0x123);
    int64_t timeout = -600000000ll;
    status("context-child-resume", NtResumeThread(child.Thread, 0), SUCCESS);
    status("context-child-wait", NtWaitForSingleObject(child.Process, 0, &timeout), SUCCESS);
    status("context-child-ended", NtQueryInformationProcess(child.Process, 0, &process,
           sizeof(process), 0), SUCCESS);
    eq("context-child-ended", "exit", (uint32_t)process.ExitStatus, 0x123);
    (void)NtClose(child.Thread); (void)NtClose(child.Process);
}

void NtProcessStartup(void *);

static HANDLE context_gate;
static unsigned context_waits, context_argument;
__attribute__((noinline)) static NTSTATUS context_waiter(void *opaque)
{
    (void)opaque;
    for (;;) {
        if (NtWaitForSingleObject(context_gate, 0, 0) != SUCCESS) fail();
        __atomic_add_fetch(&context_waits, 1, __ATOMIC_SEQ_CST);
    }
}
static void context_redirected(void *argument)
{
    __atomic_store_n(&context_argument, (unsigned)(uintptr_t)argument, __ATOMIC_SEQ_CST);
    RtlExitUserThread((NTSTATUS)0x77);
}
/* Stop the thread once it waits at the gate. Returns its context. */
static NTSTATUS stop_at_gate(HANDLE thread, HANDLE never, CONTEXT *context)
{
    for (unsigned tries = 0; tries != 1000; ++tries) {
        int64_t moment = -100000ll;
        NTSTATUS result = NtSuspendThread(thread, 0);
        if (result == SUCCESS) result = get_context(thread, context);
        if (result != SUCCESS) return result;
        if (*reg(context, CONTEXT_RCX) == (uintptr_t)context_gate
            && *reg(context, CONTEXT_RIP) - (uintptr_t)context_waiter < 0x1000) return SUCCESS;
        (void)NtResumeThread(thread, 0);
        (void)NtWaitForSingleObject(never, 0, &moment);
    }
    return TIMEOUT;
}
static void thread_context_case(void)
{
    static volatile unsigned passes;
    CONTEXT context; HANDLE never = 0, worker = 0; CLIENT_ID id = {0, 0};
    THREAD_BASIC_INFORMATION ended = {0};
    int64_t moment = -5000000ll, timeout = -100000000ll;
    child_context();
    status("context-gate", NtCreateEvent(&context_gate, 0x001f0003u, 0, 1, 0), SUCCESS);
    status("context-never", NtCreateEvent(&never, 0x001f0003u, 0, 1, 0), SUCCESS);
    status("context-worker", RtlCreateUserThread(CURRENT_PROCESS, 0, 0, 0, 0, 0, context_waiter, 0,
           &worker, &id), SUCCESS);
    status("context-wait-get", stop_at_gate(worker, never, &context), SUCCESS);
    /* The same place again: the wait goes on and still has its status. */
    status("context-wait-same", NtSetContextThread(worker, &context), SUCCESS);
    status("context-wait-same-resume", NtResumeThread(worker, 0), SUCCESS);
    status("context-wait-same-gate", NtSetEvent(context_gate, 0), SUCCESS);
    for (unsigned tries = 0; tries != 1000 && !__atomic_load_n(&context_waits, __ATOMIC_SEQ_CST); ++tries) {
        int64_t tick = -100000ll; (void)NtWaitForSingleObject(never, 0, &tick);
    }
    eq("context-wait-same", "waits", __atomic_load_n(&context_waits, __ATOMIC_SEQ_CST), 1);
    /* Another place: the wait still has to end before the thread runs there. */
    status("context-wait-again", stop_at_gate(worker, never, &context), SUCCESS);
    *reg(&context, CONTEXT_RIP) = (uintptr_t)context_redirected;
    *reg(&context, CONTEXT_RSP) = (*reg(&context, CONTEXT_RSP) & ~(uint64_t)15) - 0x108;
    *reg(&context, CONTEXT_RCX) = 0x5a;
    status("context-wait-moved", NtSetContextThread(worker, &context), SUCCESS);
    status("context-wait-moved-resume", NtResumeThread(worker, 0), SUCCESS);
    status("context-wait-goes-on", NtWaitForSingleObject(worker, 0, &moment), TIMEOUT);
    status("context-wait-moved-gate", NtSetEvent(context_gate, 0), SUCCESS);
    status("context-wait-left", NtWaitForSingleObject(worker, 0, &timeout), SUCCESS);
    status("context-wait-ended", NtQueryInformationThread(worker, 0, &ended, sizeof(ended), 0), SUCCESS);
    eq("context-wait-ended", "exit", (uint32_t)ended.ExitStatus, 0x77);
    eq("context-wait-ended", "argument", context_argument, 0x5a);
    eq("context-wait-ended", "waits", context_waits, 1);
    /* A thread may move itself, and does not return from the service then. */
    RtlCaptureContext(&context);
    if (++passes == 1) {
        *(uint32_t *)(context.Bytes + CONTEXT_FLAGS) = CONTEXT_FULL;
        status("context-self-returned", NtSetContextThread(CURRENT_THREAD, &context),
               (NTSTATUS)0x103);
    }
    eq("context-self", "passes", passes, 2);
    (void)NtClose(worker); (void)NtClose(never); (void)NtClose(context_gate);
    continued_fault();
    ++completed;
}

/* An unwind can end in two more ways than at the given place with the unwound registers. */
typedef struct { uint32_t Code, Flags; void *Record, *Address; uint32_t Count, Pad;
                 uint64_t Information[15]; } EXCEPTION_RECORD;
_Static_assert(sizeof(EXCEPTION_RECORD) == 0x98, "EXCEPTION_RECORD");
extern int unwind_frame(void (*)(void *, void *, void *));
extern char unwind_frame_end[];
uint64_t unwind_landed[3];
static uint64_t consolidation_seen, consolidation_stack;

/* The body of a `catch` runs like this. An exception in it has to find the handlers around the
   function that caught the first one, so the next frame is that function. */
static void *consolidation(EXCEPTION_RECORD *record)
{
    CONTEXT context; uint64_t image = 0, frame = 0; void *data = 0;
    RtlCaptureContext(&context);
    for (unsigned depth = 0; depth != 3; ++depth) {
        uint64_t rip = *reg(&context, CONTEXT_RIP);
        if (rip - (uintptr_t)unwind_frame < (uintptr_t)unwind_frame_end - (uintptr_t)unwind_frame) {
            consolidation_seen = depth << 16 | *reg(&context, CONTEXT_R12);
            consolidation_stack = *reg(&context, CONTEXT_RSP);
            break;
        }
        void *function = RtlLookupFunctionEntry(rip, &image, 0);
        if (function == 0) break;
        (void)RtlVirtualUnwind(0, image, rip, function, &context, &data, &frame, 0);
    }
    return (void *)record->Information[1];
}
static void leave_by_consolidation(void *frame, void *landing, void *stack)
{
    CONTEXT context; EXCEPTION_RECORD record = {0};
    record.Code = 0x80000029u; record.Count = 3;
    record.Information[0] = (uintptr_t)consolidation;
    record.Information[1] = (uintptr_t)landing;
    consolidation_stack = 0; consolidation_seen = 0;
    record.Information[2] = (uintptr_t)stack;
    RtlUnwindEx(frame, 0, &record, (void *)0x77, &context, 0);
}
static void leave_by_long_jump(void *frame, void *landing, void *stack)
{
    CONTEXT context; EXCEPTION_RECORD record = {0};
    _Alignas(16) uint64_t buffer[32] = {0};
    /* The registers of unwind_frame, as setjmp saves them there. Only R12 is another value. */
    uint64_t image = 0, establisher = 0; void *data = 0;
    RtlCaptureContext(&context);
    uint64_t rip = *reg(&context, CONTEXT_RIP);
    void *function = RtlLookupFunctionEntry(rip, &image, 0);
    (void)RtlVirtualUnwind(0, image, rip, function, &context, &data, &establisher, 0);
    static const uint16_t saved[] = {0x90, 0x98, 0xa0, 0xa8, 0xb0, 0xd8, 0xe0, 0xe8, 0xf0};
    for (unsigned index = 0; index != 9; ++index) buffer[1 + index] = *reg(&context, saved[index]);
    for (unsigned index = 0; index != 20; ++index)
        buffer[12 + index] = *reg(&context, 0x200 + index * 8);
    if (buffer[2] != (uintptr_t)stack || buffer[3] != (uintptr_t)frame) fail();
    buffer[0] = (uintptr_t)frame; buffer[6] = 0x5678;
    buffer[10] = (uintptr_t)landing; buffer[11] = 0x027f00001f80ull;
    record.Code = 0x80000026u; record.Count = 1;
    record.Information[0] = (uintptr_t)buffer;
    RtlUnwindEx(frame, landing, &record, (void *)0x99, &context, 0);
}
static void leave_by_unwind(void *frame, void *landing, void *stack)
{
    CONTEXT context;
    (void)stack;
    RtlUnwindEx(frame, landing, 0, (void *)0x55, &context, 0);
}
/* The fault of the processor itself. The unwind goes from the exception filter through the frame that
   the kernel made for the exception, and the `__finally` runs on the way. */
static volatile uint32_t fault_finally;
__declspec(noinline) static void fault(void)
{
    __asm__ volatile("movl $0x9999, %%r12d" ::: "r12");
    *(volatile int *)0x10 = 1;
}
/* Clang guards the calls in a `__try`, not its own loads and stores. */
__declspec(noinline) static void fault_in_try(void)
{
    __try {
        fault();
    } __finally {
        ++fault_finally;
    }
}
static int unwind_from_filter(void **pointers, void *frame, void *landing)
{
    CONTEXT context;
    RtlUnwindEx(frame, landing, pointers[0], (void *)0x33, &context, 0);
    return 0;
}
static void leave_by_fault(void *frame, void *landing, void *stack)
{
    (void)stack;
    fault_finally = 0;
    __try { fault_in_try(); }
    __except (unwind_from_filter((void **)_exception_info(), frame, landing)) { fail(); }
}
static uint32_t unwind_to_no_frame(void)
{
    CONTEXT context; volatile uint32_t code = 0;
    __try { RtlUnwindEx((void *)8, (void *)8, 0, 0, &context, 0); }
    __except (code = (uint32_t)_exception_code(), 1) { return code; }
    return 0;
}
static void unwind_end(const char *name, void (*leave)(void *, void *, void *), uint64_t value,
                       uint64_t kept)
{
    eq(name, "landed", (uint32_t)unwind_frame(leave), 1);
    eq(name, "value", unwind_landed[0], value);
    eq(name, "register", unwind_landed[1], kept);
    eq(name, "stack", unwind_landed[2], 0);
}
static void unwind_case(void)
{
    unwind_end("unwind-plain", leave_by_unwind, 0x55, 0x1234);
    unwind_end("unwind-long-jump", leave_by_long_jump, 0x99, 0x5678);
    unwind_end("unwind-consolidated", leave_by_consolidation, 0x77, 0x1234);
    eq("unwind-consolidated", "next-frame", consolidation_seen, 2 << 16 | 0x1234);
    eq("unwind-consolidated", "next-stack", consolidation_stack != 0, 1);
    unwind_end("unwind-fault", leave_by_fault, 0x33, 0x1234);
    eq("unwind-fault", "finally", fault_finally, 1);
    eq("unwind-no-target", "status", unwind_to_no_frame(), 0xc0000029u);
    ++completed;
}

static NTSTATUS set_delete(HANDLE file);
#define DATA_FILES 300u
#define PROVIDERS 1024u
static void process_table_case(void)
{
    static uint64_t providers[PROVIDERS];
    uint16_t name[8] = {'d', '0', '0', '0', 0}; uint32_t added = 0, named = 0, removed = 0;
    for (uint32_t file = 1; file <= DATA_FILES; ++file) {
        name[1] = (uint16_t)('0' + file / 100); name[2] = (uint16_t)('0' + file / 10 % 10);
        name[3] = (uint16_t)('0' + file % 10);
        if (LdrAddLoadAsDataTable((void *)((uintptr_t)file << 16 | 1), name, file, 0) == SUCCESS) ++added;
    }
    eq("data-file", "added", added, DATA_FILES);
    for (uint32_t file = 1; file <= DATA_FILES; ++file) {
        uint16_t *found = 0;
        if (LdrGetFileNameFromLoadAsDataTable((void *)((uintptr_t)file << 16 | 1), &found) == SUCCESS
            && found[1] == '0' + file / 100 && found[2] == '0' + file / 10 % 10
            && found[3] == '0' + file % 10 && found[4] == 0) ++named;
    }
    eq("data-file", "named", named, DATA_FILES);
    for (uint32_t file = 1; file <= DATA_FILES; ++file) {
        void *base = 0; size_t size = 0;
        if (LdrRemoveLoadAsDataTable((void *)((uintptr_t)file << 16 | 1), &base, &size, 0) == SUCCESS
            && (uintptr_t)base == (uintptr_t)file << 16 && size == file) ++removed;
    }
    eq("data-file", "removed", removed, DATA_FILES);
    status("data-file-gone", LdrRemoveLoadAsDataTable((void *)0x10001, 0, 0, 0), NOT_FOUND);

    uint32_t guid[4] = {0x1568, 0, 0, 0}, registered = 0, unregistered = 0; uint64_t extra = 0;
    for (; registered != PROVIDERS; ++registered) {
        guid[3] = registered;
        if (EtwEventRegister(guid, 0, 0, &providers[registered]) != 0) break;
    }
    eq("provider", "registered", registered, PROVIDERS);
    eq("provider", "one-too-many", EtwEventRegister(guid, 0, 0, &extra), 8);
    for (uint32_t provider = 0; provider != PROVIDERS; ++provider)
        if (EtwEventUnregister(providers[provider]) == 0) ++unregistered;
    eq("provider", "unregistered", unregistered, PROVIDERS);
    ++completed;
}

/* One name at a time: with the handle's position, or apart from it. */
static NTSTATUS next_name(HANDLE directory, uint32_t flags, unsigned char *record)
{
    IO_STATUS_BLOCK iosb; fill(record, 600, 0);
    return NtQueryDirectoryFileEx(directory, 0, 0, 0, &iosb, record, 600, 12, flags | 2, 0);
}
static void directory_ex_case(void)
{
    uint16_t units[64]; HANDLE directory = 0; IO_STATUS_BLOCK iosb = untouched();
    _Alignas(8) unsigned char first[600], second[600];
    UNICODE_STRING path = string("\\SystemRoot\\System32", units);
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    status("directory-ex-open", NtOpenFile(&directory, 1 | SYNC, &oa, &iosb, 7,
           1 | SYNC_NONALERT), SUCCESS);
    status("directory-ex-apart", next_name(directory, 0x10, first), SUCCESS);
    status("directory-ex-apart-again", next_name(directory, 0x10, second), SUCCESS);
    eq("directory-ex-apart", "same", same(first, second, 600), 1);
    status("directory-ex-first", next_name(directory, 0, second), SUCCESS);
    eq("directory-ex-first", "same", same(first, second, 600), 1);
    status("directory-ex-next", next_name(directory, 0, second), SUCCESS);
    eq("directory-ex-next", "same", same(first, second, 600), 0);
    status("directory-ex-restart", next_name(directory, 1, second), SUCCESS);
    eq("directory-ex-restart", "same", same(first, second, 600), 1);
    status("directory-ex-position", next_name(directory, 4, second), BAD_PARAMETER);
    status("directory-ex-notify-class", NtNotifyChangeDirectoryFileEx(directory, 0, 0, 0, &iosb,
           second, 600, 1, 0, 9), (NTSTATUS)0xc0000003u);
    (void)NtClose(directory);
    ++completed;
}

static uint32_t units_in(const uint16_t *text)
{ uint32_t count = 0; while (text[count]) ++count; return count; }
static NTSTATUS open_wide(HANDLE root, const uint16_t *name, HANDLE *file, uint32_t disposition,
                          uint32_t options, uint64_t *information)
{
    uint16_t bytes = (uint16_t)(units_in(name) * 2); IO_STATUS_BLOCK iosb = untouched();
    UNICODE_STRING path = {bytes, bytes, (uint16_t *)name};
    OBJECT_ATTRIBUTES oa = attributes(root, &path);
    /* A rename opens its directory without sharing deletion. */
    uint32_t access = options & DIRECTORY ? 3 : 0x00010003;
    NTSTATUS result = NtCreateFile(file, access | SYNC, &oa, &iosb, 0, 0x80, 7, disposition,
                                   options | SYNC_NONALERT, 0, 0);
    if (information) *information = iosb.Information;
    return result;
}
/* The one name in the directory that `pattern` finds is `expected`, to the letter. */
static void listed_as(const char *name, HANDLE directory, const uint16_t *pattern, const uint16_t *expected)
{
    _Alignas(8) unsigned char record[600]; IO_STATUS_BLOCK iosb;
    uint16_t bytes = (uint16_t)(units_in(pattern) * 2);
    UNICODE_STRING expression = {bytes, bytes, (uint16_t *)pattern};
    fill(record, sizeof(record), 0);
    status(name, NtQueryDirectoryFileEx(directory, 0, 0, 0, &iosb, record, sizeof(record), 12, 3,
           &expression), SUCCESS);
    bytes = (uint16_t)(units_in(expected) * 2);
    eq(name, "spelling", u32(record + 8) == bytes && same(record + 12, expected, bytes), 1);
}
/* The directory and the first file stay, so the second boot finds them. */
static void unicode_file_name_case(void)
{
    HANDLE directory = 0, kept = 0, file = 0, other = 0; uint64_t made = 0;
    _Alignas(8) unsigned char record[600]; IO_STATUS_BLOCK iosb;
    status("unicode-folder", open_wide(0, u"\\SystemRoot\\B\u00fccher", &directory, 3, DIRECTORY, 0), SUCCESS);
    status("unicode-kept", open_wide(directory, u"\u0416\u0443\u0440\u043d\u0430\u043b.TXT", &kept, 3, NON_DIRECTORY, &made), SUCCESS);
    emit("unicode-kept", "earlier-boot", made == 1, made == 1);
    eq("unicode-kept", "information", made == 1 || made == 2, 1);
    (void)NtClose(kept);
    status("unicode-other-case", open_wide(directory, u"\u0436\u0423\u0420\u041d\u0410\u041b.txt", &kept, 1, NON_DIRECTORY, 0), SUCCESS);
    (void)NtClose(kept);
    listed_as("unicode-wildcard", directory, u"\u0436\u0443*.txt", u"\u0416\u0443\u0440\u043d\u0430\u043b.TXT");

    status("unicode-create", open_wide(directory, u"\u00c4rger \u65e5\u672c.TXT", &file, 5, NON_DIRECTORY, 0), SUCCESS);
    status("unicode-collision", open_wide(directory, u"\u00e4RGER \u65e5\u672c.txt", &other, 2, NON_DIRECTORY, 0), (NTSTATUS)0xc0000035u);
    listed_as("unicode-listed", directory, u"\u00e4rger*", u"\u00c4rger \u65e5\u672c.TXT");
    status("unicode-ascii-letter", open_wide(directory, u"Arger \u65e5\u672c.TXT", &other, 1, NON_DIRECTORY, 0), (NTSTATUS)0xc0000034u);
    fill(record, sizeof(record), 0); record[16] = 10;
    for (uint32_t unit = 0; unit != 5; ++unit) {
        record[20 + unit * 2] = (unsigned char)u"\u03a9.Log"[unit];
        record[21 + unit * 2] = (unsigned char)(u"\u03a9.Log"[unit] >> 8);
    }
    for (unsigned byte = 0; byte != 8; ++byte)
        record[8 + byte] = (unsigned char)((uint64_t)(uintptr_t)directory >> byte * 8);
    status("unicode-rename", NtSetInformationFile(file, &iosb, record, 32, 10), SUCCESS);
    listed_as("unicode-renamed", directory, u"\u03c9.?og", u"\u03a9.Log");
    status("unicode-old-name", open_wide(directory, u"\u00c4rger \u65e5\u672c.TXT", &other, 1, NON_DIRECTORY, 0), (NTSTATUS)0xc0000034u);
    status("unicode-delete", set_delete(file), SUCCESS);
    (void)NtClose(file);
    status("unicode-deleted", open_wide(directory, u"\u03a9.Log", &other, 1, NON_DIRECTORY, 0), (NTSTATUS)0xc0000034u);
    const uint16_t half[] = {0xd800, 0};
    status("unicode-half-pair", open_wide(directory, half, &other, 3, NON_DIRECTORY, 0), (NTSTATUS)0xc0000033u);
    (void)NtClose(directory);
    ++completed;
}

/* Rename `file` by a bare name: no RootDirectory, and no path in the name. */
static NTSTATUS rename_in_place(HANDLE file, const uint16_t *name, int replace)
{
    _Alignas(8) unsigned char record[128]; IO_STATUS_BLOCK iosb; uint32_t units = units_in(name);
    fill(record, sizeof(record), 0); record[0] = (unsigned char)replace; record[16] = (unsigned char)(units * 2);
    for (uint32_t unit = 0; unit != units; ++unit) {
        record[20 + unit * 2] = (unsigned char)name[unit];
        record[21 + unit * 2] = (unsigned char)(name[unit] >> 8);
    }
    return NtSetInformationFile(file, &iosb, record, 20 + units * 2, 10);
}
static void simple_rename_case(void)
{
    HANDLE directory = 0, file = 0, other = 0;
    status("rename-folder", open_wide(0, u"\\SystemRoot\\System32", &directory, 1, DIRECTORY, 0), SUCCESS);
    status("rename-file", open_wide(directory, u"ntos-rename-a.tmp", &file, 5, NON_DIRECTORY, 0), SUCCESS);
    status("rename-bare", rename_in_place(file, u"Ntos-Rename-B.tmp", 0), SUCCESS);
    listed_as("rename-listed", directory, u"ntos-rename-?.tmp", u"Ntos-Rename-B.tmp");
    status("rename-old-name", open_wide(directory, u"ntos-rename-a.tmp", &other, 1, NON_DIRECTORY, 0), (NTSTATUS)0xc0000034u);
    status("rename-taken", open_wide(directory, u"ntos-rename-c.tmp", &other, 5, NON_DIRECTORY, 0), SUCCESS);
    (void)NtClose(other);
    status("rename-collision", rename_in_place(file, u"NTOS-rename-C.tmp", 0), (NTSTATUS)0xc0000035u);
    status("rename-replace", rename_in_place(file, u"NTOS-rename-C.tmp", 1), SUCCESS);
    listed_as("rename-replaced", directory, u"ntos-rename-?.tmp", u"NTOS-rename-C.tmp");
    /* This file is in the installed image, which nobody has written to. */
    status("rename-installed", rename_in_place(file, u"KBDBU.dll", 0), (NTSTATUS)0xc0000035u);
    status("rename-path", rename_in_place(file, u"drivers\\ntos.tmp", 0), (NTSTATUS)0xc0000033u);
    status("rename-delete", set_delete(file), SUCCESS);
    (void)NtClose(file);
    status("rename-deleted", open_wide(directory, u"ntos-rename-c.tmp", &other, 1, NON_DIRECTORY, 0), (NTSTATUS)0xc0000034u);
    (void)NtClose(directory);
    ++completed;
}

/* No name in the directory fits `pattern`. */
static void not_listed(const char *name, HANDLE directory, const uint16_t *pattern)
{
    _Alignas(8) unsigned char record[600]; IO_STATUS_BLOCK iosb;
    uint16_t bytes = (uint16_t)(units_in(pattern) * 2);
    UNICODE_STRING expression = {bytes, bytes, (uint16_t *)pattern};
    status(name, NtQueryDirectoryFileEx(directory, 0, 0, 0, &iosb, record, sizeof(record), 12, 3,
           &expression), (NTSTATUS)0xc000000fu);
}
/* Delete and rename files of the installed image. The first boot does it, and both boots see the
   result; `ntos-gone.tmp` stays and tells the second boot. */
static void installed_file_case(void)
{
    HANDLE directory = 0, marker = 0, file = 0, other = 0; uint64_t made = 0;
    const NTSTATUS missing = (NTSTATUS)0xc0000034u; IO_STATUS_BLOCK iosb;
    unsigned char head[64]; int64_t offset = 0;
    status("gone-folder", open_wide(0, u"\\SystemRoot\\System32", &directory, 1, DIRECTORY, 0), SUCCESS);
    status("gone-marker", open_wide(directory, u"ntos-gone.tmp", &marker, 3, NON_DIRECTORY, &made), SUCCESS);
    emit("gone-marker", "earlier-boot", made == 1, made == 1);
    (void)NtClose(marker);
    if (made == 2) {
        listed_as("gone-before", directory, u"kbdth0.*", u"kbdth0.dll");
        status("gone-open", open_wide(directory, u"kbdth0.dll", &file, 1, NON_DIRECTORY, 0), SUCCESS);
        status("gone-delete", set_delete(file), SUCCESS);
        (void)NtClose(file);
        /* Deleted when its handle closes. */
        status("gone-on-close", open_wide(directory, u"KBDTH1.DLL", &file, 1, NON_DIRECTORY | 0x1000, 0), SUCCESS);
        (void)NtClose(file);
        status("gone-move-open", open_wide(directory, u"kbdth2.dll", &file, 1, NON_DIRECTORY, 0), SUCCESS);
        status("gone-write", NtWriteFile(file, 0, 0, 0, &iosb, "NT", 2, &offset, 0), SUCCESS);
        status("gone-move", rename_in_place(file, u"Ntos-Moved.tmp", 0), SUCCESS);
        (void)NtClose(file);
        /* A new file takes the place of an installed one and is then deleted. */
        status("gone-over-open", open_wide(directory, u"ntos-over.tmp", &file, 5, NON_DIRECTORY, 0), SUCCESS);
        status("gone-over", rename_in_place(file, u"kbdth3.dll", 1), SUCCESS);
        status("gone-over-delete", set_delete(file), SUCCESS);
        (void)NtClose(file);
    }
    status("gone-deleted", open_wide(directory, u"kbdth0.dll", &other, 1, NON_DIRECTORY, 0), missing);
    status("gone-closed", open_wide(directory, u"kbdth1.dll", &other, 1, NON_DIRECTORY, 0), missing);
    status("gone-old-name", open_wide(directory, u"kbdth2.dll", &other, 1, NON_DIRECTORY, 0), missing);
    status("gone-replaced", open_wide(directory, u"kbdth3.dll", &other, 1, NON_DIRECTORY, 0), missing);
    not_listed("gone-listed", directory, u"kbdth?.dll");
    listed_as("gone-moved", directory, u"ntos-moved.*", u"Ntos-Moved.tmp");
    /* The write changed two bytes of it and kept the others. */
    status("gone-moved-open", open_wide(directory, u"ntos-moved.tmp", &file, 1, NON_DIRECTORY, 0), SUCCESS);
    status("gone-moved-read", NtReadFile(file, 0, 0, 0, &iosb, head, sizeof head, &offset, 0), SUCCESS);
    eq("gone-moved", "written", same(head, "NT", 2), 1);
    offset = (int64_t)u32(head + 60);
    status("gone-moved-header", NtReadFile(file, 0, 0, 0, &iosb, head, 4, &offset, 0), SUCCESS);
    eq("gone-moved", "kept", same(head, "PE\0", 4), 1);
    (void)NtClose(file);
    /* The name is free again, and a new file of that name hides nothing. */
    status("gone-again", open_wide(directory, u"kbdth0.dll", &file, 2, NON_DIRECTORY, &made), SUCCESS);
    eq("gone-again", "information", made, 2);
    status("gone-again-delete", set_delete(file), SUCCESS);
    (void)NtClose(file);
    status("gone-at-last", open_wide(directory, u"kbdth0.dll", &other, 1, NON_DIRECTORY, 0), missing);
    (void)NtClose(directory);
    ++completed;
}

static NTSTATUS open_to_delete(const uint16_t *name, HANDLE *file, uint32_t options)
{
    uint16_t bytes = (uint16_t)(units_in(name) * 2); IO_STATUS_BLOCK iosb;
    UNICODE_STRING path = {bytes, bytes, (uint16_t *)name};
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    return NtCreateFile(file, 0x00010001 | SYNC, &oa, &iosb, 0, 0, 7, 1, options | SYNC_NONALERT, 0, 0);
}
/* Delete a directory of the installed image that holds one file. As above, the first boot does it. */
static void installed_directory_case(void)
{
    HANDLE directory = 0, file = 0, other = 0; uint64_t made = 0;
    static const uint16_t folder[] = u"\\SystemRoot\\3rdParty", only[] = u"\\SystemRoot\\3rdParty\\mesa-licenses.zip";
    const NTSTATUS missing = (NTSTATUS)0xc0000034u, not_empty = (NTSTATUS)0xc0000101u;
    status("folder-marker", open_wide(0, u"\\SystemRoot\\ntos-folder.tmp", &other, 3, NON_DIRECTORY, &made), SUCCESS);
    emit("folder-marker", "earlier-boot", made == 1, made == 1);
    (void)NtClose(other);
    if (made == 2) {
        /* It is kept as long as it holds a file. */
        status("folder-on-close", open_to_delete(folder, &directory, DIRECTORY | 0x1000), SUCCESS);
        (void)NtClose(directory);
        status("folder-kept", open_to_delete(folder, &directory, DIRECTORY), SUCCESS);
        status("folder-full", set_delete(directory), not_empty);
        listed_as("folder-file", directory, u"*.zip", u"mesa-licenses.zip");
        status("folder-file-open", open_to_delete(only, &file, NON_DIRECTORY | 0x1000), SUCCESS);
        (void)NtClose(file);
        status("folder-delete", set_delete(directory), SUCCESS);
        (void)NtClose(directory);
    }
    status("folder-gone", open_to_delete(folder, &directory, DIRECTORY), missing);
    status("folder-file-gone", open_to_delete(only, &file, NON_DIRECTORY), (NTSTATUS)0xc000003au);
    status("folder-no-path", open_wide(0, only, &file, 2, NON_DIRECTORY, 0), (NTSTATUS)0xc000003au);
    status("folder-parent", open_wide(0, u"\\SystemRoot", &other, 1, DIRECTORY, 0), SUCCESS);
    not_listed("folder-listed", other, u"3rdParty");
    (void)NtClose(other);
    /* A new directory of that name doesn't bring the file back, and it can be deleted at once. */
    status("folder-again", open_wide(0, folder, &directory, 2, DIRECTORY, 0), SUCCESS);
    not_listed("folder-again-empty", directory, u"*.zip");
    (void)NtClose(directory);
    status("folder-again-open", open_to_delete(folder, &directory, DIRECTORY), SUCCESS);
    status("folder-again-delete", set_delete(directory), SUCCESS);
    (void)NtClose(directory);
    status("folder-at-last", open_to_delete(folder, &directory, DIRECTORY), missing);
    ++completed;
}

/* A control set `Select` names. */
static NTSTATUS selected_set(const char *name, uint32_t *number)
{
    uint16_t units[96], value_units[16]; HANDLE key = 0; uint32_t length = 0;
    _Alignas(8) unsigned char value[16];
    UNICODE_STRING path = string("\\Registry\\Machine\\System\\Select", units);
    UNICODE_STRING value_name = string(name, value_units);
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    NTSTATUS result = NtOpenKey(&key, 1, &oa);
    if (result != SUCCESS) return result;
    result = NtQueryValueKey(key, &value_name, 2, value, 16, &length);
    (void)NtClose(key);
    if (result == SUCCESS && u32(value + 4) != 4) return BAD_PARAMETER;
    *number = u32(value + 12);
    return result;
}
/* A service key inside control set `number`. */
static NTSTATUS service_in_set(uint32_t number)
{
    uint16_t units[96]; HANDLE key = 0;
    UNICODE_STRING path = string("\\Registry\\Machine\\System\\ControlSet000\\Services\\Eventlog", units);
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    if (number == 0 || number > 999) return BAD_PARAMETER;
    for (size_t digit = 37; number; number /= 10) units[digit--] += (uint16_t)(number % 10);
    NTSTATUS result = NtOpenKey(&key, 1, &oa);
    if (result == SUCCESS) (void)NtClose(key);
    return result;
}

/* A child runs this once the first session has its window station directory. smss starts sessions
 * after it has initialized the registry, which is when the kernel reads the policy. The child then
 * accepts the boot, and the kernel saves the current control set. */
static void accept_boot(void *peb)
{
    (void)peb;
    uint16_t units[40]; HANDLE stations = 0;
    UNICODE_STRING path = string("\\Sessions\\1\\Windows\\WindowStations", units);
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    int64_t half_second = -5000000;
    for (unsigned attempt = 0; NtOpenDirectoryObject(&stations, 1, &oa) != SUCCESS; ++attempt) {
        if (attempt == 1200) fail();
        (void)NtWaitForSingleObject(CURRENT_PROCESS, 0, &half_second);
    }
    uint32_t before = 0, current = 0, saved = 0;
    status("boot-accept-before", selected_set("LastKnownGood", &before), SUCCESS);
    status("boot-accept-current", selected_set("Current", &current), SUCCESS);
    /* STATUS_RETRY: another registry change came in between. */
    NTSTATUS accepted = (NTSTATUS)0xc000022du;
    for (unsigned attempt = 0; accepted == (NTSTATUS)0xc000022du && attempt != 100; ++attempt)
        accepted = NtInitializeRegistry(2);
    status("boot-accept", accepted, SUCCESS);
    status("boot-accept-again", NtInitializeRegistry(2), (NTSTATUS)0xc0000022u);
    status("boot-accept-saved", selected_set("LastKnownGood", &saved), SUCCESS);
    eq("boot-accept-saved", "is-new", saved != before && saved != current, 1);
    emit("boot-accept-saved", "number", saved, saved);
    status("boot-accept-service", service_in_set(saved), SUCCESS);
    eq("boot-accept-replaced", "gone", before == current || service_in_set(before) != SUCCESS, 1);
    (void)NtTerminateProcess(CURRENT_PROCESS, SUCCESS);
    fail();
}

/* From this image's second boot on, the set `Select` names is the copy that `accept_boot` had the
 * kernel make in the boot before. */
static void last_known_good_case(void)
{
    uint32_t number = 0; uint16_t units[64]; void *parameters = 0; CONTEXT context;
    status("last-known-good-value", selected_set("LastKnownGood", &number), SUCCESS);
    emit("last-known-good-value", "number", number, number);
    status("last-known-good-service", service_in_set(number), SUCCESS);

    RTL_USER_PROCESS_INFORMATION child = {0};
    UNICODE_STRING image = string("\\SystemRoot\\System32\\file_acceptance.exe", units);
    child.Size = sizeof(child);
    NTSTATUS created = RtlCreateProcessParameters(&parameters, &image, 0, 0, &image, 0, 0, 0, 0, 0);
    if (created == SUCCESS) {
        created = RtlCreateUserProcess(&image, 0x40, parameters, 0, 0, 0, 0, 0, 0, &child);
        (void)RtlDestroyProcessParameters(parameters);
    }
    status("boot-accept-child", created, SUCCESS);
    status("boot-accept-child-get", get_context(child.Thread, &context), SUCCESS);
    *reg(&context, CONTEXT_RCX) += (uintptr_t)accept_boot - (uintptr_t)NtProcessStartup;
    status("boot-accept-child-set", NtSetContextThread(child.Thread, &context), SUCCESS);
    status("boot-accept-child-start", NtResumeThread(child.Thread, 0), SUCCESS);
    (void)NtClose(child.Thread); (void)NtClose(child.Process);
    ++completed;
}

/* SystemProcessInformation: the Idle process, System and this process, with its thread. */
static uint64_t field(const unsigned char *record, uint32_t offset, uint32_t bytes)
{
    uint64_t value = 0;
    while (bytes != 0) value = value << 8 | record[offset + --bytes];
    return value;
}
static int ends_with(const uint16_t *units, uint32_t count, const char *tail)
{
    uint32_t length = 0;
    while (tail[length] != 0) ++length;
    if (count < length) return 0;
    for (uint32_t i = 0; i < length; ++i)
        if (units[count - length + i] != (uint16_t)tail[i]) return 0;
    return 1;
}
static int process_named(const unsigned char *record, const char *name)
{
    uint32_t length = 0;
    while (name[length] != 0) ++length;
    return field(record, 0x38, 2) == length * 2
        && ends_with((const uint16_t *)(uintptr_t)field(record, 0x40, 8), length, name);
}
static void process_list_case(void)
{
    static unsigned char list[0x40000];
    static uint16_t name[256];
    uint64_t basic[6]; uint32_t need = 0, used = 0, at = 0, threads = 0;
    const unsigned char *system = 0, *self = 0;
    status("process-list-basic", NtQueryInformationProcess(CURRENT_PROCESS, 0, basic, sizeof(basic), 0), SUCCESS);
    status("process-list-length", NtQuerySystemInformation(5, 0, 0, &need), (NTSTATUS)0xc0000004u);
    eq("process-list-length", "sufficient", need > 0x100 && need <= sizeof(list), 1);
    status("process-list", NtQuerySystemInformation(5, list, sizeof(list), &used), SUCCESS);
    eq("process-list-idle", "first", field(list, 0x50, 8) == 0 && field(list, 0x38, 2) == 0
       && field(list, 4, 4) != 0, 1);
    for (;;) {
        const unsigned char *record = list + at;
        if (field(record, 0x50, 8) == 4) system = record;
        if (field(record, 0x50, 8) == basic[4]) self = record;
        if (field(record, 0, 4) == 0) break;
        at += (uint32_t)field(record, 0, 4);
        if (at + 0x100 > used) { fail(); }
    }
    eq("process-list-system", "named", system != 0 && process_named(system, "System"), 1);
    eq("process-list-self", "named", self != 0 && process_named(self, "file_acceptance.exe"), 1);
    eq("process-list-self", "parent", field(self, 0x58, 8), basic[5]);
    eq("process-list-self", "memory", field(self, 0x78, 8) != 0 && field(self, 0x90, 8) != 0, 1);
    eq("process-list-self", "private", field(self, 8, 8) != 0 && field(self, 8, 8) < field(self, 0x90, 8), 1);
    eq("process-list-self", "io", field(self, 0xd0, 8) != 0 && field(self, 0xe8, 8) != 0, 1);
    eq("process-list-self", "created", field(self, 0x20, 8) != 0, 1);
    for (uint32_t i = 0; i < field(self, 4, 4); ++i)
        threads += field(self + 0x100 + i * 0x50, 0x28, 8) == basic[4]
            && field(self + 0x100 + i * 0x50, 0x30, 8) != 0;
    eq("process-list-self", "threads", threads != 0 && threads == field(self, 4, 4), 1);
    status("process-list-extended", NtQuerySystemInformation(57, list, sizeof(list), &need), SUCCESS);
    eq("process-list-extended", "longer", need > used, 1);

    struct { uint64_t process; UNICODE_STRING name; } id = { basic[4], { 0, 0, 0 } };
    status("process-id-name-length", NtQuerySystemInformation(88, &id, sizeof(id), 0), (NTSTATUS)0xc0000004u);
    eq("process-id-name-length", "sufficient", id.name.MaximumLength > 2
       && id.name.MaximumLength <= sizeof(name), 1);
    id.name.Buffer = name;
    status("process-id-name", NtQuerySystemInformation(88, &id, sizeof(id), 0), SUCCESS);
    eq("process-id-name", "same", ends_with(name, id.name.Length / 2u, "file_acceptance.exe"), 1);
    id.process = 2; id.name.Length = 0;
    status("process-id-unknown", NtQuerySystemInformation(88, &id, sizeof(id), 0), (NTSTATUS)0xc000000bu);
    ++completed;
}

/* The processors that all records of one relationship name together. */
static uint64_t related_processors(uint32_t relation, uint32_t mask_offset, NTSTATUS *result)
{
    static unsigned char records[0x4000];
    uint64_t processors = 0; uint32_t used = 0;
    *result = NtQuerySystemInformationEx(107, &relation, sizeof(relation), records, sizeof(records), &used);
    if (*result != SUCCESS) return 0;
    for (uint32_t at = 0; at < used; at += (uint32_t)field(records, at + 4, 4)) {
        if (field(records, at, 4) != relation || field(records, at + 4, 4) == 0) return 0;
        processors |= field(records, at + mask_offset, 8);
    }
    return processors;
}
static void processor_topology_case(void)
{
    static unsigned char records[0x4000];
    uint32_t need = 0, used = 0, relation = 0; NTSTATUS result; HANDLE process = 0;
    uint64_t group = related_processors(4, 0x48, &result), cores = 0, count = 0;
    status("processor-group", result, SUCCESS);
    for (uint64_t rest = group; rest != 0; rest &= rest - 1) ++count;
    eq("processor-group", "some", count != 0, 1);
    eq("processor-cores", "all", related_processors(0, 0x20, &result) == group, 1);
    eq("processor-packages", "all", related_processors(3, 0x20, &result) == group, 1);
    eq("processor-caches", "all", related_processors(2, 0x28, &result) == group, 1);
    status("processor-no-relation", NtQuerySystemInformationEx(107, 0, 0, records, sizeof(records), 0), (NTSTATUS)0xc000000du);
    status("processor-length", NtQuerySystemInformationEx(107, &relation, sizeof(relation), 0, 0, &need), (NTSTATUS)0xc0000004u);
    eq("processor-length", "needed", need >= 0x30, 1);

    status("processor-old-length", NtQuerySystemInformation(73, 0, 0, &need), (NTSTATUS)0xc0000004u);
    status("processor-old", NtQuerySystemInformation(73, records, sizeof(records), &used), SUCCESS);
    eq("processor-old", "length", used == need && used % 0x20 == 0, 1);
    for (uint32_t at = 0; at < used; at += 0x20)
        if (field(records, at + 8, 4) == 0) cores |= field(records, at, 8);
    eq("processor-old", "cores", cores == group, 1);

    status("processor-node", NtQuerySystemInformation(55, records, sizeof(records), 0), SUCCESS);
    eq("processor-node", "all", field(records, 0, 4) == 0 && field(records, 8, 8) == group, 1);
    status("processor-sets", NtQuerySystemInformationEx(175, &process, sizeof(process), records, sizeof(records), &used), SUCCESS);
    eq("processor-sets", "one-each", used == count * 0x20 && field(records, 0, 4) == 0x20, 1);
    process = (HANDLE)0x7ff0;
    status("processor-sets-handle", NtQuerySystemInformationEx(175, &process, sizeof(process), records, sizeof(records), 0), (NTSTATUS)0xc0000008u);
    ++completed;
}

/* Every processor's time goes on while this thread waits, and its idle time is part of it. */
static void processor_time_case(void)
{
    static unsigned char before[0x400], after[0x400];
    uint64_t cycles[64]; uint32_t used = 0, sizes = 0; int64_t half_second = -5000000;
    uint64_t slowest = ~0ull;
    unsigned grown = 0, ordered = 0, idle = 0, count;
    status("processor-times-short", NtQuerySystemInformation(8, before, 0x2f, 0), (NTSTATUS)0xc0000004u);
    status("processor-times-one", NtQuerySystemInformation(8, before, 0x30, &used), SUCCESS);
    eq("processor-times-one", "length", used, 0x30);
    status("processor-times", NtQuerySystemInformation(8, before, sizeof(before), &used), SUCCESS);
    count = used / 0x30;
    eq("processor-times", "length", count != 0 && used == count * 0x30, 1);
    (void)NtWaitForSingleObject(CURRENT_PROCESS, 0, &half_second);
    status("processor-times-later", NtQuerySystemInformation(8, after, sizeof(after), &used), SUCCESS);
    for (unsigned i = 0; i < count; ++i) {
        const unsigned char *was = before + i * 0x30, *is = after + i * 0x30;
        uint64_t old_all = field(was, 8, 8) + field(was, 16, 8), all = field(is, 8, 8) + field(is, 16, 8);
        if (all - old_all < slowest) slowest = all - old_all;
        grown += all >= old_all + 4000000 && all <= old_all + 100000000;
        ordered += field(is, 0, 8) <= field(is, 8, 8) && field(is, 0, 8) >= field(was, 0, 8);
        idle += field(is, 0, 8) > field(was, 0, 8);
    }
    emit("processor-times-later", "slowest", slowest, slowest);
    eq("processor-times-later", "grown", grown == count, 1);
    eq("processor-times-later", "ordered", ordered == count, 1);
    eq("processor-times-later", "some-idle", idle != 0, 1);
    status("processor-cycles", NtQuerySystemInformation(83, cycles, sizeof(cycles), &sizes), SUCCESS);
    eq("processor-cycles", "length", sizes, count * 8);
    status("processor-cycles-short", NtQuerySystemInformation(83, cycles, 4, 0), (NTSTATUS)0xc0000023u);
    ++completed;
}

/* Attributes, and the handles of the object in all processes. */
static void object_basic(HANDLE handle, const char *name, uint32_t attributes_expected, uint32_t handles)
{
    uint8_t record[56];
    status(name, NtQueryObject(handle, 0, record, sizeof(record), 0), SUCCESS);
    eq(name, "attributes", field(record, 0, 4), attributes_expected);
    if (!handles) return;
    eq(name, "handles", field(record, 8, 4), handles);
    eq(name, "pointers", field(record, 12, 4) > handles, 1);
}

/* An inheritable event of this process is in both lists of handles, under the type number that
 * NtQueryObject gives, here and in its list of all types. */
static void handle_list_case(void)
{
    static unsigned char list[0x100000];
    static unsigned char types[0x2000];
    uint64_t basic[6]; unsigned char type[0x100]; uint32_t need = 0, used = 0, at = 8, found = 0;
    HANDLE event = 0; OBJECT_ATTRIBUTES oa = attributes(0, 0);
    oa.Attributes = 2;
    status("handle-list-basic", NtQueryInformationProcess(CURRENT_PROCESS, 0, basic, sizeof(basic), 0), SUCCESS);
    status("handle-list-event", NtCreateEvent(&event, 0x00100002, &oa, 0, 0), SUCCESS);
    status("handle-list-type", NtQueryObject(event, 2, type, sizeof(type), &used), SUCCESS);
    status("handle-list-types", NtQueryObject(0, 3, types, sizeof(types), &used), SUCCESS);
    for (uint32_t i = 0; i < field(types, 0, 4) && at + 0x68 <= used; ++i) {
        const unsigned char *record = types + at;
        found += record[0x5a] == type[0x5a] && field(record, 0, 2) == 10
              && ((const uint16_t *)(record + 0x68))[0] == 'E' && ((const uint16_t *)(record + 0x68))[1] == 'v';
        at = (at + 0x68 + (uint32_t)field(record, 2, 2) + 7) & ~7u;
    }
    eq("handle-list-types", "event", found, 1);

    status("handle-list-length", NtQuerySystemInformation(16, 0, 0, &need), (NTSTATUS)0xc0000004u);
    status("handle-list", NtQuerySystemInformation(16, list, sizeof(list), &used), SUCCESS);
    eq("handle-list", "length", need > 8 && used == 8 + field(list, 0, 4) * 24, 1);
    found = 0;
    for (at = 8; at < used; at += 24)
        found += field(list + at, 0, 2) == basic[4] && field(list + at, 6, 2) == (uint64_t)event
              && list[at + 4] == type[0x5a] && list[at + 5] == 2 && field(list + at, 16, 4) == 0x00100002;
    eq("handle-list", "event", found, 1);
    status("handle-list-extended", NtQuerySystemInformation(64, list, sizeof(list), &used), SUCCESS);
    eq("handle-list-extended", "length", used == 16 + field(list, 0, 8) * 40, 1);
    found = 0;
    for (at = 16; at < used; at += 40)
        found += field(list + at, 8, 8) == basic[4] && field(list + at, 16, 8) == (uint64_t)event
              && field(list + at, 30, 2) == type[0x5a] && field(list + at, 32, 4) == 2
              && field(list + at, 24, 4) == 0x00100002;
    eq("handle-list-extended", "event", found, 1);

    HANDLE duplicate = 0, root = 0; uint16_t units[8];
    UNICODE_STRING root_name = string("\\", units);
    OBJECT_ATTRIBUTES root_attributes = attributes(0, &root_name);
    object_basic(event, "object-basic-single", 2, 1);
    status("object-duplicate", NtDuplicateObject(CURRENT_PROCESS, event, CURRENT_PROCESS, &duplicate, 0, 0, 2), SUCCESS);
    object_basic(event, "object-basic-original", 2, 2);
    object_basic(duplicate, "object-basic-duplicate", 0, 2);
    HANDLE inherited = 0, same_attributes = 0;
    status("object-duplicate-inherit", NtDuplicateObject(CURRENT_PROCESS, duplicate, CURRENT_PROCESS, &inherited, 0, 2, 2), SUCCESS);
    object_basic(inherited, "object-basic-inherit", 2, 3);
    status("object-duplicate-same", NtDuplicateObject(CURRENT_PROCESS, inherited, CURRENT_PROCESS, &same_attributes, 0, 0, 6), SUCCESS);
    object_basic(same_attributes, "object-basic-same", 2, 4);
    (void)NtClose(inherited);
    (void)NtClose(same_attributes);
    status("object-type-totals", NtQueryObject(event, 2, type, sizeof(type), 0), SUCCESS);
    eq("object-type-totals", "counted", field(type, 0x10, 4) >= 1 && field(type, 0x14, 4) > field(type, 0x10, 4), 1);
    (void)NtClose(duplicate);
    object_basic(event, "object-basic-closed", 2, 1);
    status("object-root-open", NtOpenDirectoryObject(&root, 1, &root_attributes), SUCCESS);
    object_basic(root, "object-basic-permanent", 0x10, 0);
    (void)NtClose(root);
    (void)NtClose(event);
    status("handle-list-closed", NtQuerySystemInformation(16, list, sizeof(list), &used), SUCCESS);
    found = 0;
    for (at = 8; at < used; at += 24)
        found += field(list + at, 0, 2) == basic[4] && field(list + at, 6, 2) == (uint64_t)event;
    eq("handle-list-closed", "gone", found, 0);
    ++completed;
}

/* Whether the registry says the same manufacturer as the table's `text`. */
static int registry_manufacturer_is(const unsigned char *text)
{
    uint16_t units[96], value_units[32]; HANDLE key = 0; uint32_t length = 0, same = 0;
    _Alignas(8) unsigned char value[256];
    UNICODE_STRING path = string("\\Registry\\Machine\\Hardware\\Description\\System\\BIOS", units);
    UNICODE_STRING name = string("SystemManufacturer", value_units);
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    status("machine-bios-key", NtOpenKey(&key, 1, &oa), SUCCESS);
    status("machine-bios-manufacturer", NtQueryValueKey(key, &name, 2, value, sizeof(value), &length), SUCCESS);
    (void)NtClose(key);
    if (u32(value + 4) != 1) return 0;
    while (text[same] != 0 && field(value, 12 + same * 2, 2) == text[same]) ++same;
    return same != 0 && text[same] == 0 && field(value, 12 + same * 2, 2) == 0 && u32(value + 8) == same * 2 + 2;
}

/* The SMBIOS table: the system's structure is there, and the walk ends at the last structure. */
static void machine_smbios_checks(unsigned char *firmware, uint32_t size)
{
    uint32_t *request = (uint32_t *)firmware, used = 0, at = 24, system = 0, end = 0, maker = 0;
    request[0] = 0x52534d42; request[1] = 0; request[2] = 0; request[3] = 0; /* 'RSMB', every table */
    status("machine-smbios-list", NtQuerySystemInformation(76, firmware, size, &used), SUCCESS);
    eq("machine-smbios-list", "id", used == 20 ? field(firmware, 16, 4) : 1, 0);
    request[1] = 1;
    status("machine-smbios", NtQuerySystemInformation(76, firmware, size, &used), SUCCESS);
    eq("machine-smbios", "length", used > 24 && field(firmware, 20, 4) == used - 24, 1);
    eq("machine-smbios", "version", firmware[17] >= 2, 1);
    while (!end && at + 4 <= used && firmware[at + 1] >= 4) {
        system += firmware[at] == 1;
        end = firmware[at] == 127;
        uint32_t string_number = firmware[at] == 1 ? firmware[at + 4] : 0;
        at += firmware[at + 1];
        if (string_number != 0) {
            maker = at;
            while (--string_number != 0) while (firmware[maker++] != 0) {}
        }
        while (at + 2 <= used && (firmware[at] | firmware[at + 1]) != 0) ++at;
        at += 2;
    }
    eq("machine-smbios", "system", system, 1);
    eq("machine-smbios", "end", end && at == used, 1);
    eq("machine-bios-manufacturer", "same", maker != 0 && registry_manufacturer_is(firmware + maker), 1);
}

/* Records about the machine that repeat, or add to, those of older classes. */
static void machine_record_case(void)
{
    static unsigned char modules[0x20000];
    unsigned char older[0x100], record[0x200]; uint32_t used = 0, count, same = 0, based = 0;
    status("machine-file-cache-short", NtQuerySystemInformation(21, record, 0x3f, 0), (NTSTATUS)0xc0000004u);
    status("machine-file-cache", NtQuerySystemInformation(21, record, 0x40, &used), SUCCESS);
    eq("machine-file-cache", "length", used, 0x40);
    eq("machine-file-cache", "pages", field(record, 0, 8) == field(record, 0x28, 8) * 0x1000, 1);
    static unsigned char firmware[0x40000];
    uint32_t *request = (uint32_t *)firmware, listed = 0, sum = 0;
    request[0] = 0x41435049; request[1] = 0; /* 'ACPI', every signature */
    status("machine-firmware-list", NtQuerySystemInformation(76, firmware, sizeof(firmware), &used), SUCCESS);
    for (uint32_t i = 16; i < used; i += 4) listed += field(firmware, i, 4) == 0x50434146; /* FACP */
    eq("machine-firmware-list", "fadt", listed, 1);
    request[1] = 1; request[2] = 0x50434146; request[3] = 0;
    status("machine-firmware-short", NtQuerySystemInformation(76, firmware, 16, &used), (NTSTATUS)0xc0000023u);
    status("machine-firmware", NtQuerySystemInformation(76, firmware, sizeof(firmware), &used), SUCCESS);
    for (uint32_t i = 16; i < used; ++i) sum += firmware[i];
    eq("machine-firmware", "length", used - 16 == field(firmware, 20, 4) && request[3] == used - 16, 1);
    eq("machine-firmware", "checksum", sum & 0xff, 0);
    request[2] = 0x454e4f4e; /* NONE */
    status("machine-firmware-absent", NtQuerySystemInformation(76, firmware, sizeof(firmware), 0), (NTSTATUS)0xc0000225u);
    machine_smbios_checks(firmware, sizeof(firmware));
    status("machine-alignment", NtQuerySystemInformation(58, record, 4, 0), SUCCESS);
    eq("machine-alignment", "bytes", field(record, 0, 4), 64);

    status("machine-basic-older", NtQuerySystemInformation(0, older, 0x40, 0), SUCCESS);
    status("machine-basic-emulated", NtQuerySystemInformation(62, record, 0x40, 0), SUCCESS);
    status("machine-basic-native", NtQuerySystemInformation(114, record + 0x40, 0x40, 0), SUCCESS);
    for (uint32_t i = 0; i < 0x40; ++i)
        same += older[i] == record[i] && older[i] == record[0x40 + i];
    eq("machine-basic", "same", same, 0x40);

    status("machine-processor-older", NtQuerySystemInformation(1, older, 12, 0), SUCCESS);
    status("machine-processor-emulated", NtQuerySystemInformation(63, record, 12, 0), SUCCESS);
    eq("machine-processor-emulated", "record", field(record, 0, 2) == 0 && field(record, 2, 8) == field(older, 2, 8), 1);
    status("machine-features", NtQuerySystemInformation(154, record, sizeof(record), &used), SUCCESS);
    eq("machine-features", "record", used == 32 && field(record, 0, 4) == field(older, 8, 4) && !field(record, 8, 8), 1);
    status("machine-brand-short", NtQuerySystemInformation(105, record, 48, &used), (NTSTATUS)0xc0000004u);
    eq("machine-brand-short", "length", used, 49);
    status("machine-brand-unaligned", NtQuerySystemInformation(105, record + 1, 49, 0), (NTSTATUS)0x80000002u);
    record[48] = 1;
    status("machine-brand", NtQuerySystemInformation(105, record, 49, 0), SUCCESS);
    eq("machine-brand", "text", record[0] && !record[48], 1);

    status("machine-debugger", NtQuerySystemInformation(149, record, 3, 0), SUCCESS);
    eq("machine-debugger", "flags", field(record, 0, 3), 0);
    status("machine-integrity", NtQuerySystemInformation(103, record, 8, 0), SUCCESS);
    eq("machine-integrity", "record", field(record, 0, 8), 8);

    status("machine-zone-older", NtQuerySystemInformation(44, older, 0xac, 0), SUCCESS);
    status("machine-zone", NtQuerySystemInformation(102, record, sizeof(record), &used), SUCCESS);
    same = 0;
    for (uint32_t i = 0; i < 0xac; ++i)
        same += older[i] == record[i];
    eq("machine-zone", "record", used == 0x1b0 && same == 0xac && field(record, 0xac, 2) != 0, 1);

    status("machine-modules-older", NtQuerySystemInformation(11, modules, sizeof(modules), 0), SUCCESS);
    count = (uint32_t)field(modules, 0, 4);
    status("machine-modules", NtQuerySystemInformation(77, modules, sizeof(modules), &used), SUCCESS);
    eq("machine-modules", "length", used, count * 0x140 + 2);
    for (uint32_t at = 0; at + 2 < used && field(modules, at, 2) == 0x140; at += 0x140)
        based += field(modules, at + 0x20, 4) != 0 && field(modules, at + 0x138, 8) != 0;
    eq("machine-modules", "headers", count && based == count, 1);
    ++completed;
}

/* Events in the root directory; only a caller that asks for it compares them without case. */
static NTSTATUS named_event(const char *name, uint32_t flags, HANDLE *event)
{
    uint16_t units[32]; UNICODE_STRING path = string(name, units);
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    oa.Attributes = flags;
    return NtCreateEvent(event, 0x001f0003, &oa, 0, 0);
}
static void object_name_case(void)
{
    uint16_t units[8]; HANDLE root = 0, first = 0, second = 0, again = 0, refused = 0;
    UNICODE_STRING path = string("\\", units);
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    oa.Length = 56;
    status("name-long-attributes", NtOpenDirectoryObject(&root, 1, &oa), (NTSTATUS)0xc000000du);
    oa.Length = 48; oa.Attributes = 0x1040;
    status("name-unknown-attribute", NtOpenDirectoryObject(&root, 1, &oa), (NTSTATUS)0xc000000du);
    oa.Attributes = 0x40;
    status("name-root-open", NtOpenDirectoryObject(&root, 1, &oa), SUCCESS);
    status("name-root-event", named_event("\\", 0, &refused), (NTSTATUS)0xc0000035u);
    status("name-create", named_event("\\NameCase", 0, &first), SUCCESS);
    status("name-taken", named_event("\\NameCase", 0, &refused), (NTSTATUS)0xc0000035u);
    status("name-other-case", named_event("\\NAMECASE", 0, &second), SUCCESS);
    status("name-without-case", named_event("\\namecase", 0xc0, &again), (NTSTATUS)0x40000000);
    (void)NtClose(again); (void)NtClose(second); (void)NtClose(first); (void)NtClose(root);
    ++completed;
}

/* A port is found by its exact name, and a link's connection goes to the port behind it. */
static NTSTATUS named_port(const char *name, uint32_t flags, HANDLE *port)
{
    uint16_t units[32]; UNICODE_STRING path = string(name, units);
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    oa.Attributes = flags;
    return NtCreatePort(port, &oa, 0, 0x100, 0);
}
static NTSTATUS connect_port(const char *name)
{
    uint16_t units[32]; UNICODE_STRING path = string(name, units);
    struct { uint32_t Length, Level; uint8_t Dynamic, EffectiveOnly; } qos = {12, 2, 1, 1};
    HANDLE connection = 0;
    return NtConnectPort(&connection, &path, &qos, 0, 0, 0, 0, 0);
}
static NTSTATUS port_link_worker(void *context)
{
    (void)context;
    status("port-link-connect", connect_port("\\PortLink"), (NTSTATUS)0xc0000041u);
    (void)NtTerminateThread(CURRENT_THREAD, SUCCESS);
    fail();
}
static void port_name_case(void)
{
    static uint64_t message[0x128 / 8];
    uint16_t link_units[16], target_units[16];
    UNICODE_STRING link_name = string("\\PortLink", link_units);
    UNICODE_STRING target = string("\\PortCase", target_units);
    OBJECT_ATTRIBUTES oa = attributes(0, &link_name);
    HANDLE first = 0, second = 0, refused = 0, link = 0, worker = 0; CLIENT_ID id = {0, 0};
    int64_t timeout = -100000000ll;
    status("port-create", named_port("\\PortCase", 0, &first), SUCCESS);
    status("port-taken", named_port("\\PortCase", 0, &refused), (NTSTATUS)0xc0000035u);
    status("port-other-case", named_port("\\PORTCASE", 0, &second), SUCCESS);
    status("port-without-case", named_port("\\portcase", 0x40, &refused), (NTSTATUS)0xc0000035u);
    status("port-connect-case", connect_port("\\portcase"), (NTSTATUS)0xc0000034u);
    status("port-link", NtCreateSymbolicLinkObject(&link, 1, &oa, &target), SUCCESS);
    status("port-link-worker", RtlCreateUserThread(CURRENT_PROCESS, 0, 0, 0, 0, 0,
           port_link_worker, 0, &worker, &id), SUCCESS);
    status("port-listen", NtListenPort(first, message), SUCCESS);
    /* PORT_MESSAGE: the type at 4, the client's process and thread at 8. */
    eq("port-listen", "type", field((unsigned char *)message, 4, 2) & 0xff, 10);
    eq("port-listen", "client-thread", field((unsigned char *)message, 0x10, 8)
       == (uint64_t)(uintptr_t)id.UniqueThread, 1);
    status("port-refuse", NtAcceptConnectPort(&refused, 0, message, 0, 0, 0), SUCCESS);
    status("port-link-wait", NtWaitForSingleObject(worker, 0, &timeout), SUCCESS);
    (void)NtClose(worker); (void)NtClose(link); (void)NtClose(second); (void)NtClose(first);
    ++completed;
}

/* The status block is a driver's answer; a request no driver got leaves it alone. */
static void refused(const char *name, NTSTATUS returned, IO_STATUS_BLOCK *iosb)
{
    IO_STATUS_BLOCK before = untouched();
    status(name, returned, (NTSTATUS)0xc0000008u);
    eq(name, "iosb-unchanged", iosb->Status == before.Status
       && iosb->Information == before.Information, 1);
    *iosb = before;
}
static void refused_request_case(void)
{
    IO_STATUS_BLOCK iosb = untouched();
    refused("refused-control", NtDeviceIoControlFile(0, 0, 0, 0, &iosb, 0x00120000u, 0, 0, 0, 0), &iosb);
    refused("refused-fs-control", NtFsControlFile(0, 0, 0, 0, &iosb, 0x00090000u, 0, 0, 0, 0), &iosb);
    refused("refused-flush", NtFlushBuffersFile(0, &iosb), &iosb);
    ++completed;
}

/* A handle that names only a device answers for that device and for nothing else. */
static NTSTATUS open_bare(UNICODE_STRING *path, HANDLE *file, uint32_t access)
{
    IO_STATUS_BLOCK iosb;
    OBJECT_ATTRIBUTES oa = attributes(0, path);
    return NtOpenFile(file, access | SYNC, &oa, &iosb, 7, SYNC_NONALERT);
}
static NTSTATUS query_volume(HANDLE file, IO_STATUS_BLOCK *iosb, uint32_t *words, uint32_t class_id)
{
    *iosb = untouched();
    fill(words, 64, 0xee);
    return NtQueryVolumeInformationFile(file, iosb, words, class_id == 4 ? 8 : 64, class_id);
}
static void direct_device_case(void)
{
    uint16_t units[64]; _Alignas(8) uint32_t words[16]; uint32_t used = 0; IO_STATUS_BLOCK iosb;
    struct { UNICODE_STRING name; uint16_t text[256]; } object;
    HANDLE pipes = 0, folder = 0, volume = 0;
    UNICODE_STRING path = string("\\Device\\NamedPipe", units);
    status("direct-pipes-open", open_bare(&path, &pipes, 0x80), SUCCESS);
    status("direct-pipes-device", query_volume(pipes, &iosb, words, 4), SUCCESS);
    eq("direct-pipes-device", "information", iosb.Information, 8);
    eq("direct-pipes-device", "type", words[0], 0x11);
    eq("direct-pipes-device", "mounted", words[1] & 0x20, 0);
    eq("direct-pipes-device", "beyond", words[2], 0xeeeeeeeeu);
    status("direct-pipes-name", query_volume(pipes, &iosb, words, 5), (NTSTATUS)0xc0000010u);
    status("direct-pipes-close", NtClose(pipes), SUCCESS);
    /* With a separator behind it the name is the root directory's, and the driver answers:
       the pipe file system calls itself "NPFS". */
    path = string("\\Device\\NamedPipe\\", units);
    status("pipes-root-open", open_bare(&path, &pipes, 0x80), SUCCESS);
    status("pipes-root-name", query_volume(pipes, &iosb, words, 5), SUCCESS);
    eq("pipes-root-name", "information", iosb.Information, 20);
    eq("pipes-root-name", "name-bytes", words[2], 8);
    status("pipes-root-close", NtClose(pipes), SUCCESS);

    /* The position of a synchronous handle belongs to the handle, whatever its driver knows. */
    uint64_t position = UINT64_MAX;
    path = string("\\Device\\NamedPipe\\", units);
    status("position-pipes-open", open_bare(&path, &pipes, 0x81), SUCCESS);
    status("position-first", NtQueryInformationFile(pipes, &iosb, &position, 8, 14), SUCCESS);
    eq("position-first", "offset", position, 0);
    position = 0x123;
    status("position-set", NtSetInformationFile(pipes, &iosb, &position, 8, 14), SUCCESS);
    eq("position-set", "information", iosb.Information, 0);
    position = UINT64_MAX; iosb = untouched();
    status("position-negative", NtSetInformationFile(pipes, &iosb, &position, 8, 14),
           (NTSTATUS)0xc000000du);
    eq("position-negative", "iosb-unchanged", iosb.Status == untouched().Status
       && iosb.Information == untouched().Information, 1);
    status("position-again", NtQueryInformationFile(pipes, &iosb, &position, 8, 14), SUCCESS);
    eq("position-again", "information", iosb.Information, 8);
    eq("position-again", "offset", position, 0x123);
    status("position-pipes-close", NtClose(pipes), SUCCESS);

    path = string("\\SystemRoot\\Fonts", units);
    status("direct-folder-open", open_bare(&path, &folder, 0x80), SUCCESS);
    status("direct-folder-name", NtQueryObject(folder, 1, &object, sizeof(object), &used), SUCCESS);
    status("direct-folder-device", query_volume(folder, &iosb, words, 4), SUCCESS);
    eq("direct-folder-device", "type", words[0], 7);
    eq("direct-folder-device", "mounted", words[1] & 0x20, 0x20);
    uint32_t characteristics = words[1];
    status("direct-folder-size", query_volume(folder, &iosb, words, 3), SUCCESS);
    status("direct-folder-close", NtClose(folder), SUCCESS);

    /* The volume itself: the first two components, "\Device\<volume>". */
    uint16_t bytes = 0;
    for (unsigned separators = 0; bytes != object.name.Length; bytes += 2)
        if (object.name.Buffer[bytes / 2] == '\\' && ++separators == 3) break;
    object.name.Length = bytes;
    status("direct-volume-open", open_bare(&object.name, &volume, 0x80), SUCCESS);
    status("direct-volume-device", query_volume(volume, &iosb, words, 4), SUCCESS);
    eq("direct-volume-device", "type", words[0], 7);
    eq("direct-volume-device", "same-characteristics", words[1] == characteristics, 1);
    status("direct-volume-size", query_volume(volume, &iosb, words, 3), (NTSTATUS)0xc0000010u);
    eq("direct-volume-size", "iosb-unchanged", iosb.Status == untouched().Status
       && iosb.Information == untouched().Information, 1);
    status("direct-volume-close", NtClose(volume), SUCCESS);
    ++completed;
}

/* A file system asks the memory manager before it cuts, writes or deletes a file. */
#define USER_MAPPED ((NTSTATUS)0xc0000243u)
#define CANNOT_DELETE ((NTSTATUS)0xc0000121u)
#define SHARING_VIOLATION ((NTSTATUS)0xc0000043u)
static unsigned char image_bytes[0x40000];

static NTSTATUS open_path(const char *name, HANDLE *file, uint32_t access, uint32_t disposition)
{
    uint16_t units[64]; IO_STATUS_BLOCK iosb;
    UNICODE_STRING path = string(name, units);
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    return NtCreateFile(file, access | SYNC, &oa, &iosb, 0, 0x80, 7, disposition,
                        NON_DIRECTORY | SYNC_NONALERT, 0, 0);
}
static NTSTATUS set_end(HANDLE file, int64_t size)
{ IO_STATUS_BLOCK iosb; return NtSetInformationFile(file, &iosb, &size, sizeof(size), 20); }
static NTSTATUS set_delete(HANDLE file)
{ IO_STATUS_BLOCK iosb; uint8_t yes = 1; return NtSetInformationFile(file, &iosb, &yes, 1, 13); }
static NTSTATUS map_file(HANDLE section, void **view, uint32_t protection)
{
    size_t size = 0; *view = 0;
    return NtMapViewOfSection(section, CURRENT_PROCESS, view, 0, 0, 0, &size, 2, 0, protection);
}
static NTSTATUS image_section(HANDLE *section, HANDLE file)
{ return NtCreateSection(section, 0xd, 0, 0, 0x20, 0x01000000u, file); }

/* A Section has a descriptor only together with a name. */
static void section_security_case(void)
{
    uint16_t units[64]; UNICODE_STRING name = string("\\NtosSectionSecurity", units);
    OBJECT_ATTRIBUTES oa = attributes(0, &name); oa.SecurityDescriptor = (void *)system_reads;
    int64_t size = 0x1000; HANDLE section = 0;
    unsigned char descriptor[64]; uint32_t length = 0;
    status("section-unnamed", NtCreateSection(&section, 0xf001f, 0, &size, 4, 0x08000000u, 0), SUCCESS);
    status("section-unnamed-query", NtQuerySecurityObject(section, 7, descriptor, sizeof(descriptor), &length), SUCCESS);
    eq("section-unnamed-query", "empty", length == 20 && field(descriptor, 0, 4) == 0x80000001u
       && !field(descriptor, 4, 8) && !field(descriptor, 12, 8), 1);
    status("section-unnamed-set", NtSetSecurityObject(section, 4, (void *)system_reads), (NTSTATUS)0xc00000d7u);
    (void)NtClose(section);

    status("section-named", NtCreateSection(&section, 0xf001f, &oa, &size, 4, 0x08000000u, 0), SUCCESS);
    status("section-named-query", NtQuerySecurityObject(section, 4, descriptor, sizeof(descriptor), &length), SUCCESS);
    eq("section-named-query", "creator", length == sizeof(system_reads)
       && field(descriptor, 32, 4) == 0x00020009 /* without the bits a Section does not have */, 1);
    status("section-named-set", NtSetSecurityObject(section, 4, (void *)deny_all), SUCCESS);
    status("section-named-changed", NtQuerySecurityObject(section, 4, descriptor, sizeof(descriptor), &length), SUCCESS);
    eq("section-named-changed", "content", length == sizeof(deny_all) && same(descriptor, deny_all, sizeof(deny_all)), 1);
    (void)NtClose(section);
    ++completed;
}

/* A Directory's descriptor decides who opens it, and its handles who reads and changes it. */
static void directory_security_case(void)
{
    uint16_t units[64]; UNICODE_STRING name = string("\\NtosDirectorySecurity", units);
    OBJECT_ATTRIBUTES create = attributes(0, &name), oa = attributes(0, &name);
    HANDLE directory = 0, query = 0, reader = 0, refused = 0;
    unsigned char descriptor[64]; uint32_t length = 0;
    create.SecurityDescriptor = (void *)system_reads;
    status("directory-create", NtCreateDirectoryObject(&directory, 0xf000f, &create), SUCCESS);
    status("directory-query", NtQuerySecurityObject(directory, 4, descriptor, sizeof(descriptor), &length), SUCCESS);
    eq("directory-query", "creator", length == sizeof(system_reads)
       && field(descriptor, 32, 4) == 0x00020009 /* without the bits a Directory does not have */, 1);
    status("directory-open-more", NtOpenDirectoryObject(&refused, 2, &oa), ACCESS_DENIED);
    status("directory-open-query", NtOpenDirectoryObject(&query, 1, &oa), SUCCESS);
    status("directory-query-right", NtQuerySecurityObject(query, 4, descriptor, sizeof(descriptor), &length), ACCESS_DENIED);
    status("directory-open-read", NtOpenDirectoryObject(&reader, 0x20000, &oa), SUCCESS);
    status("directory-read", NtQuerySecurityObject(reader, 4, descriptor, sizeof(descriptor), &length), SUCCESS);
    status("directory-set-right", NtSetSecurityObject(reader, 4, (void *)deny_all), ACCESS_DENIED);
    status("directory-set-fault", NtSetSecurityObject(directory, 4, (void *)16), (NTSTATUS)0xc0000005u);
    status("directory-set", NtSetSecurityObject(directory, 4, (void *)deny_all), SUCCESS);
    status("directory-changed", NtQuerySecurityObject(reader, 4, descriptor, sizeof(descriptor), &length), SUCCESS);
    eq("directory-changed", "content", length == sizeof(deny_all) && same(descriptor, deny_all, sizeof(deny_all)), 1);
    status("directory-closed-to-all", NtOpenDirectoryObject(&refused, 1, &oa), ACCESS_DENIED);
    (void)NtClose(reader); (void)NtClose(query); (void)NtClose(directory);
    status("directory-gone", NtOpenDirectoryObject(&refused, 1, &oa), (NTSTATUS)0xc0000034u);
    ++completed;
}

/* What this process has read and written since it asked before. */
static void io_counters(uint64_t counters[6])
{ status("io-counters-query", NtQueryInformationProcess(CURRENT_PROCESS, 2, counters, 48, 0), SUCCESS); }
static void io_counters_case(void)
{
    unsigned char bytes[0x123]; uint64_t before[6], after[6], memory[14];
    HANDLE file = 0; IO_STATUS_BLOCK iosb; int64_t start = 0, end = sizeof(bytes);
    io_counters(before);
    status("io-counters-create", open_path("\\SystemRoot\\Fonts\\ntos-counted.tmp", &file, 0x10003, 5), SUCCESS);
    fill(bytes, sizeof(bytes), 0x5a);
    status("io-counters-write", NtWriteFile(file, 0, 0, 0, &iosb, bytes, sizeof(bytes), &start, 0), SUCCESS);
    status("io-counters-read", NtReadFile(file, 0, 0, 0, &iosb, bytes, 0x21, &start, 0), SUCCESS);
    status("io-counters-read-end", NtReadFile(file, 0, 0, 0, &iosb, bytes, 0x21, &end, 0), (NTSTATUS)0xc0000011u);
    io_counters(after);
    eq("io-counters", "reads", after[0] - before[0], 2);
    eq("io-counters", "writes", after[1] - before[1], 1);
    eq("io-counters", "others", after[2] != before[2], 1);
    eq("io-counters", "read-bytes", after[3] - before[3], 0x21);
    eq("io-counters", "written-bytes", after[4] - before[4], sizeof(bytes));
    status("io-counters-delete", set_delete(file), SUCCESS);
    status("io-counters-close", NtClose(file), SUCCESS);
    status("memory-counters", NtQueryInformationProcess(CURRENT_PROCESS, 3, memory, sizeof(memory), 0), SUCCESS);
    eq("memory-counters", "private-part", memory[12] != 0 && memory[12] < memory[4], 1);
    ++completed;
}

/* An "e" and its accent join, and a name takes the form that a name server knows. */
static void unicode_normalization_case(void)
{
    static const uint16_t apart[] = {'e', 0x301, 0}, joined[] = {0xe9, 0};
    static const uint16_t name[] = {'b', 0xfc, 'c', 'h', 'e', 'r', '.', 'd', 'e', 0};
    static const uint16_t ascii[] = {'x','n','-','-','b','c','h','e','r','-','k','v','a','.','d','e',0};
    uint16_t text[32]; int32_t length = 0; unsigned char normal = 9;
    status("normalize-length", RtlNormalizeString(1, apart, -1, 0, &length), SUCCESS);
    eq("normalize-length", "units", (uint32_t)length, 9);
    status("normalize", RtlNormalizeString(1, apart, -1, text, &length), SUCCESS);
    eq("normalize", "text", length == 2 && same(text, joined, sizeof(joined)), 1);
    status("normalized-not", RtlIsNormalizedString(1, apart, -1, &normal), SUCCESS);
    eq("normalized-not", "normal", normal, 0);
    status("normalized", RtlIsNormalizedString(1, joined, -1, &normal), SUCCESS);
    eq("normalized", "normal", normal, 1);
    status("normalize-form", RtlNormalizeString(3, apart, -1, text, &length), (NTSTATUS)0xc0000034u);
    length = 32;
    status("name-to-ascii", RtlIdnToAscii(0, name, -1, text, &length), SUCCESS);
    eq("name-to-ascii", "text", length == 17 && same(text, ascii, sizeof(ascii)), 1);
    length = 32;
    status("name-to-unicode", RtlIdnToUnicode(0, ascii, -1, text, &length), SUCCESS);
    eq("name-to-unicode", "text", length == 10 && same(text, name, sizeof(name)), 1);
    ++completed;
}

static void mapped_file_case(void)
{
    const char *name = "\\SystemRoot\\Fonts\\ntos-mapped.tmp";
    HANDLE file = 0, other = 0, section = 0; void *view = 0;
    status("mapped-create", open_path(name, &file, 0x10003, 5), SUCCESS);
    status("mapped-size", set_end(file, 0x2000), SUCCESS);
    status("mapped-section", NtCreateSection(&section, 0xf001f, 0, 0, 4, 0x08000000u, file), SUCCESS);
    status("mapped-view", map_file(section, &view, 4), SUCCESS);
    ((volatile unsigned char *)view)[0x1800] = 0x5a;
    status("mapped-cut", set_end(file, 0x1000), USER_MAPPED);
    status("mapped-grow", set_end(file, 0x3000), SUCCESS);
    status("mapped-keep", set_end(file, 0x2000), SUCCESS);
    status("mapped-overwrite", open_path(name, &other, 1, 5), USER_MAPPED);
    status("mapped-delete", set_delete(file), CANNOT_DELETE);
    status("mapped-write-open", open_path(name, &other, 2, 1), SUCCESS);
    status("mapped-write-close", NtClose(other), SUCCESS);
    status("mapped-unmap", NtUnmapViewOfSection(CURRENT_PROCESS, view), SUCCESS);
    status("mapped-section-close", NtClose(section), SUCCESS);
    status("mapped-cut-after", set_end(file, 0x1000), SUCCESS);
    status("mapped-overwrite-after", open_path(name, &other, 1, 5), SUCCESS);
    status("mapped-overwrite-close", NtClose(other), SUCCESS);
    status("mapped-remove", set_delete(file), SUCCESS);
    status("mapped-close", NtClose(file), SUCCESS);
    ++completed;
}

/* This program's own file, and a copy of it that is mapped, rewritten and mapped again. */
static void mapped_image_case(void)
{
    const char *self = "\\SystemRoot\\System32\\file_acceptance.exe";
    const char *name = "\\SystemRoot\\Fonts\\ntos-image.tmp";
    HANDLE file = 0, other = 0, section = 0; void *view = 0;
    IO_STATUS_BLOCK iosb = untouched(); int64_t start = 0;
    status("image-self-open", open_path(self, &file, 1, 1), SUCCESS);
    status("image-self-read", NtReadFile(file, 0, 0, 0, &iosb, image_bytes, sizeof(image_bytes),
           &start, 0), SUCCESS);
    const uint32_t length = (uint32_t)iosb.Information;
    status("image-self-close", NtClose(file), SUCCESS);
    status("image-self-write", open_path(self, &other, 2, 1), SHARING_VIOLATION);

    status("image-create", open_path(name, &file, 2, 5), SUCCESS);
    status("image-write", NtWriteFile(file, 0, 0, 0, &iosb, image_bytes, length, &start, 0), SUCCESS);
    status("image-close", NtClose(file), SUCCESS);
    status("image-open", open_path(name, &file, 0x10021, 1), SUCCESS);
    status("image-section", image_section(&section, file), SUCCESS);
    NTSTATUS mapped = map_file(section, &view, 0x20);
    if (mapped == (NTSTATUS)0x40000003u) mapped = SUCCESS; /* STATUS_IMAGE_NOT_AT_BASE */
    status("image-view", mapped, SUCCESS);
    status("image-write-open", open_path(name, &other, 2, 1), SHARING_VIOLATION);
    status("image-delete", set_delete(file), CANNOT_DELETE);
    status("image-unmap", NtUnmapViewOfSection(CURRENT_PROCESS, view), SUCCESS);
    status("image-section-close", NtClose(section), SUCCESS);
    /* Nobody uses the image now. A longer file must not be taken for the one that was mapped. */
    status("image-rewrite-open", open_path(name, &other, 2, 1), SUCCESS);
    status("image-rewrite", NtWriteFile(other, 0, 0, 0, &iosb, image_bytes, length + 0x200, &start, 0),
           SUCCESS);
    status("image-rewrite-close", NtClose(other), SUCCESS);
    status("image-new-section", image_section(&section, file), SUCCESS);
    status("image-new-close", NtClose(section), SUCCESS);
    status("image-remove", set_delete(file), SUCCESS);
    status("image-done", NtClose(file), SUCCESS);
}

/* A 32-bit program's image is a section like any other. This 64-bit process may map it, and is
 * told that the code is not its own. */
static void low_allocation(const char *name, uintptr_t zero_bits, NTSTATUS expected)
{
    void *base = 0; size_t size = 0x1000;
    status(name, NtAllocateVirtualMemory(CURRENT_PROCESS, &base, zero_bits, &size, 0x3000, PAGE_RW),
           expected);
    if (expected) return;
    eq(name, "low", (uintptr_t)base < 0x80000000u, 1);
    *(volatile uint32_t *)base = 1;
    status("x86-free", NtFreeVirtualMemory(CURRENT_PROCESS, &base, &size, 0x8000), SUCCESS);
}

static void x86_image_case(void)
{
    HANDLE file = 0, section = 0; void *view = 0; size_t size = 0;
    _Alignas(8) unsigned char information[64];
    status("x86-open", open_path("\\SystemRoot\\SysWOW64\\ntdll.dll", &file, 0x21, 1), SUCCESS);
    status("x86-section", image_section(&section, file), SUCCESS);
    status("x86-query", NtQuerySection(section, 1, information, sizeof(information), 0), SUCCESS);
    eq("x86-query", "machine", *(uint16_t *)(information + 0x30), 0x14c);
    eq("x86-query", "code", information[0x32], 1);
    status("x86-view", NtMapViewOfSection(section, CURRENT_PROCESS, &view, 0x7fffffff, 0, 0, &size, 2, 0,
           0x20), (NTSTATUS)0x4000000eu); /* STATUS_IMAGE_MACHINE_TYPE_MISMATCH */
    eq("x86-view", "low", (uintptr_t)view + size <= 0x80000000u, 1);
    const unsigned char *bytes = view;
    eq("x86-view", "machine", *(uint16_t *)(bytes + *(uint32_t *)(bytes + 0x3c) + 4), 0x14c);
    status("x86-unmap", NtUnmapViewOfSection(CURRENT_PROCESS, view), SUCCESS);
    status("x86-section-close", NtClose(section), SUCCESS);
    status("x86-close", NtClose(file), SUCCESS);
    low_allocation("x86-count", 1, SUCCESS);
    low_allocation("x86-mask", 0x7fffffff, SUCCESS);
    low_allocation("x86-no-count", 22, (NTSTATUS)0xc00000f1u);
    ++completed;
}

static uint32_t x86_dword(HANDLE process, uint64_t address)
{
    uint32_t value = 0;
    if (NtReadVirtualMemory(process, (void *)(uintptr_t)address, &value, sizeof(value), 0)) fail();
    return value;
}

/* A 32-bit program gets a process with both forms of each block. Its thread never runs here. */
typedef struct { HANDLE process, thread; CLIENT_ID client; uint64_t info[11]; } X86_PROCESS;
static NTSTATUS x86_create(const char *path, uint32_t thread_flags, X86_PROCESS *out)
{
    uint16_t units[64]; void *parameters = 0; uint64_t attributes[9] = {0};
    UNICODE_STRING image = string(path, units);
    fill(out, sizeof(*out), 0);
    out->info[0] = sizeof(out->info);
    NTSTATUS created = RtlCreateProcessParameters(&parameters, &image, 0, 0, &image, 0, 0, 0, 0, 0);
    if (created == SUCCESS) {
        attributes[0] = sizeof(attributes);
        attributes[1] = 0x20005; attributes[2] = image.Length; attributes[3] = (uintptr_t)units;
        attributes[5] = 0x10003; attributes[6] = sizeof(out->client);
        attributes[7] = (uintptr_t)&out->client;
        created = NtCreateUserProcess(&out->process, &out->thread, 0x1fffff, 0x1fffff, 0, 0, 0,
                                      thread_flags, parameters, out->info, attributes);
        (void)RtlDestroyProcessParameters(parameters);
    }
    return created;
}

static void x86_process_case(void)
{
    static const char path[] = "\\SystemRoot\\SysWOW64\\reg.exe";
    uint16_t units[64], found[64]; uint64_t peb32 = 0; THREAD_BASIC_INFORMATION basic; X86_PROCESS child;
    UNICODE_STRING image = string(path, units);
    status("wow-create", x86_create(path, 1, &child), SUCCESS);
    HANDLE process = child.process, thread = child.thread;
    const uint64_t *create = child.info; CLIENT_ID client = child.client;
    status("wow-peb", NtQueryInformationProcess(process, 26, &peb32, sizeof(peb32), 0), SUCCESS);
    eq("wow-peb", "created", peb32 != 0 && peb32 == (uint32_t)create[8], 1);
    eq("wow-peb", "low", peb32 < 0x7fff0000u, 1);
    uint32_t base = x86_dword(process, peb32 + 8);
    eq("wow-peb", "image", x86_dword(process, base + x86_dword(process, base + 0x3c) + 4) & 0xffff, 0x14c);
    eq("wow-peb", "machines", x86_dword(process, peb32 + 0x480 + 0x20), 0x014c8664);
    uint16_t running = 0xffff, native = 0;
    status("wow-machines", RtlWow64GetProcessMachines(process, &running, &native), SUCCESS);
    eq("wow-machines", "running", running, 0x14c);
    eq("wow-machines", "native", native, 0x8664);
    status("wow-own-machines", RtlWow64GetProcessMachines(CURRENT_PROCESS, &running, &native), SUCCESS);
    eq("wow-own-machines", "running", running, 0);

    /* The 32-bit parameters: ImagePathName is a UNICODE_STRING32 at 0x38. */
    uint32_t block = x86_dword(process, peb32 + 0x10);
    eq("wow-parameters", "created", block != 0 && block == (uint32_t)create[6], 1);
    eq("wow-parameters", "length", x86_dword(process, block + 0x38) & 0xffff, image.Length);
    status("wow-parameters", NtReadVirtualMemory(process, (void *)(uintptr_t)x86_dword(process, block + 0x3c),
           found, image.Length, 0), SUCCESS);
    eq("wow-parameters", "image", same(found, units, image.Length), 1);

    /* Both TEBs. The saved registers are at the top of the 64-bit stack. */
    status("wow-thread", NtQueryInformationThread(thread, 0, &basic, sizeof(basic), 0), SUCCESS);
    uint64_t teb = (uintptr_t)basic.TebBaseAddress, teb32 = teb + 0x2000;
    eq("wow-teb", "low", teb32 < 0x7fff0000u, 1);
    eq("wow-teb", "link", x86_dword(process, teb) == teb32 && x86_dword(process, teb + 0x180c) == 0x2000, 1);
    eq("wow-teb", "self", x86_dword(process, teb32 + 0x18) == teb32, 1);
    eq("wow-teb", "peb", x86_dword(process, teb32 + 0x30) == peb32, 1);
    eq("wow-teb", "thread", x86_dword(process, teb32 + 0x24) == (uintptr_t)client.UniqueThread, 1);
    uint32_t area = x86_dword(process, teb + 0x1488), stack = x86_dword(process, teb32 + 4);
    eq("wow-registers", "place", area != 0 && area == x86_dword(process, teb + 8), 1);
    eq("wow-registers", "machine", x86_dword(process, area) >> 16, 0x14c);
    eq("wow-registers", "code", x86_dword(process, area + 4 + 0xbc), 0x23);
    eq("wow-registers", "stack", x86_dword(process, area + 4 + 0xc4) == stack && stack < 0x7fff0000u, 1);
    eq("wow-registers", "peb", x86_dword(process, area + 4 + 0xa4) == peb32, 1);

    /* The same registers through the thread, before it has run: ContextFlags, then Ebx at 0xa4,
       SegCs at 0xbc and Esp at 0xc4. */
    uint32_t context[0x2cc / 4];
    fill(context, sizeof(context), 0);
    context[0] = 0x10007;
    status("wow-context", RtlWow64GetThreadContext(thread, context), SUCCESS);
    eq("wow-context", "code", context[0xbc / 4], 0x23);
    eq("wow-context", "peb", context[0xa4 / 4] == peb32, 1);
    eq("wow-context", "stack", context[0xc4 / 4] == stack, 1);
    context[0] = 0x10002; context[0xa0 / 4] = 0x12345678;
    status("wow-context-set", RtlWow64SetThreadContext(thread, context), SUCCESS);
    context[0xa0 / 4] = 0;
    status("wow-context-again", RtlWow64GetThreadContext(thread, context), SUCCESS);
    eq("wow-context-again", "esi", context[0xa0 / 4], 0x12345678);

    void *memory = 0; size_t size = 0x1000;
    status("wow-allocate", NtAllocateVirtualMemory(process, &memory, 0, &size, 0x3000, PAGE_RW), SUCCESS);
    eq("wow-allocate", "low", (uintptr_t)memory < 0x7fff0000u, 1);
    status("wow-end", NtTerminateProcess(process, SUCCESS), SUCCESS);
    status("wow-wait", NtWaitForSingleObject(process, 0, 0), SUCCESS);
    (void)NtClose(thread); (void)NtClose(process);
    ++completed;
}

/* A 32-bit program runs: its loader, its system calls and its end. */
static void x86_run_case(void)
{
    static const char path[] = "\\SystemRoot\\System32\\x86_child.exe";
    HANDLE file = 0; IO_STATUS_BLOCK iosb = untouched(); X86_PROCESS child; int64_t start = 0;
    PROCESS_BASIC_INFORMATION basic = {0}; int64_t timeout = -600000000ll;
    uint32_t size = (uint32_t)(x86_child_file_end - x86_child_file);
    status("wow-run-file", open_path(path, &file, 2, 5), SUCCESS);
    status("wow-run-write", NtWriteFile(file, 0, 0, 0, &iosb, (void *)x86_child_file, size, &start, 0),
           SUCCESS);
    eq("wow-run-write", "whole", iosb.Information == size, 1);
    (void)NtClose(file);
    status("wow-run", x86_create(path, 0, &child), SUCCESS);
    status("wow-run-end", NtWaitForSingleObject(child.process, 0, &timeout), SUCCESS);
    status("wow-run-result", NtQueryInformationProcess(child.process, 0, &basic, sizeof(basic), 0), SUCCESS);
    eq("wow-run-result", "found", (uint32_t)basic.ExitStatus, 0x32b177ff);
    (void)NtClose(child.thread); (void)NtClose(child.process);
    ++completed;
}

typedef struct {
    uint32_t state, pad; CLIENT_ID client; EXCEPTION_RECORD record; uint64_t chance;
} DEBUG_EVENT;
_Static_assert(sizeof(DEBUG_EVENT) == 0xb8, "DBGUI_WAIT_STATE_CHANGE");
static const char x86_child_path[] = "\\SystemRoot\\System32\\x86_child.exe";

/* Leave the program when it has stopped for its debugger. Returns its exit status. */
static uint32_t x86_debugger_leaves(uint32_t object_flags)
{
    PROCESS_BASIC_INFORMATION basic = {0}; X86_PROCESS child; HANDLE debug = 0; DEBUG_EVENT event;
    int64_t timeout = -600000000ll;
    if (x86_create(x86_child_path, 1, &child) != SUCCESS) return 1;
    if (NtCreateDebugObject(&debug, 0x1f000f, 0, object_flags) != SUCCESS) return 2;
    if (NtDebugActiveProcess(child.process, debug) != SUCCESS) return 3;
    (void)NtResumeThread(child.thread, 0);
    for (;;) {
        if (NtWaitForDebugEvent(debug, 0, &timeout, &event) != SUCCESS) return 4;
        if (event.state == 7) break;
        if (NtDebugContinue(debug, &event.client, 0x00010002) != SUCCESS) return 5;
    }
    if (NtClose(debug) != SUCCESS) return 6;
    if (NtWaitForSingleObject(child.process, 0, &timeout) != SUCCESS) return 7;
    (void)NtQueryInformationProcess(child.process, 0, &basic, sizeof(basic), 0);
    (void)NtClose(child.thread); (void)NtClose(child.process);
    return (uint32_t)basic.ExitStatus;
}

/* The same program under a debugger. The 64-bit loader stops once and then the 32-bit one, whose
   breakpoint has a code of its own. The 32-bit loader's messages come as exceptions too. The
   program's faults go back to its own handler. */
static void x86_debug_case(void)
{
    DEBUG_EVENT event;
    PROCESS_BASIC_INFORMATION basic = {0}; X86_PROCESS child; HANDLE debug = 0;
    uint64_t peb32 = 0; uint32_t states[2] = {0}, codes[2] = {0}, stops = 0, faults = 0, prints = 0, waited;
    status("wow-debug", x86_create(x86_child_path, 1, &child), SUCCESS);
    status("wow-debug-object", NtCreateDebugObject(&debug, 0x1f000f, 0, 0), SUCCESS);
    status("wow-debug-attach", NtDebugActiveProcess(child.process, debug), SUCCESS);
    (void)NtQueryInformationProcess(child.process, 26, &peb32, sizeof(peb32), 0);
    eq("wow-debug-attach", "marked", x86_dword(child.process, peb32) >> 16 & 0xff, 1);
    (void)NtResumeThread(child.thread, 0);
    do {
        int64_t timeout = -600000000ll; NTSTATUS answer = 0x00010002;
        waited = (uint32_t)NtWaitForDebugEvent(debug, 0, &timeout, &event);
        if (waited != 0) break;
        if (event.state >= 6 && event.state <= 8) {
            uint32_t code = event.record.Code;
            if (code == 0xc000001du || code == 0xc0000005u) { ++faults; answer = (NTSTATUS)0x80010001; }
            else if (code == 0x40010006u) ++prints; /* DBG_PRINTEXCEPTION_C */
            else { if (stops < 2) { states[stops] = event.state; codes[stops] = code; } ++stops; }
        }
        if (NtDebugContinue(debug, &event.client, answer) != SUCCESS) break;
    } while (event.state != 5);
    eq("wow-debug-wait", "status", waited, 0);
    eq("wow-debug-stops", "count", stops, 2);
    eq("wow-debug-native", "state", states[0], 7);
    eq("wow-debug-native", "code", codes[0], 0x80000003u);
    eq("wow-debug-guest", "state", states[1], 6);
    eq("wow-debug-guest", "code", codes[1], 0x4000001fu);
    eq("wow-debug-print", "seen", prints != 0, 1);
    eq("wow-debug-faults", "count", faults >= 4 && faults % 2 == 0, 1);
    status("wow-debug-end", NtWaitForSingleObject(child.process, 0, 0), SUCCESS);
    (void)NtQueryInformationProcess(child.process, 0, &basic, sizeof(basic), 0);
    eq("wow-debug-end", "found", (uint32_t)basic.ExitStatus, 0x32b177ff);
    (void)NtClose(debug); (void)NtClose(child.thread); (void)NtClose(child.process);
    /* Without its debugger the program handles the breakpoint and goes on, or it ends as well. */
    eq("wow-debug-left", "found", x86_debugger_leaves(0), 0x32b177ff);
    eq("wow-debug-left-killed", "found", x86_debugger_leaves(1), 0xc0000354u);
    ++completed;
}

/* Which pages of an allocation were written, by this program or by the system for it. */
static unsigned char *written_base;
static NTSTATUS written_query(uint32_t flags, void *base, size_t size, uintptr_t capacity, uint64_t *mask)
{
    void *pages[8]; uintptr_t count = capacity; uint32_t granularity = 0;
    NTSTATUS result = NtGetWriteWatch(CURRENT_PROCESS, flags, base, size, pages, &count, &granularity);
    *mask = 0;
    if (result == SUCCESS && (granularity != 4096 || count > capacity)) return AV;
    for (uintptr_t i = 0; result == SUCCESS && i != count; ++i)
        *mask |= (uint64_t)1 << (((unsigned char *)pages[i] - written_base) / 4096);
    return result;
}
static void written_pages(const char *name, uint32_t flags, size_t offset, size_t size,
                          uintptr_t capacity, uint64_t expected)
{
    uint64_t mask;
    status(name, written_query(flags, written_base + offset, size, capacity, &mask), SUCCESS);
    eq(name, "pages", mask, expected);
}
static void written_refused(const char *name, uint32_t flags, void *base, size_t size, uintptr_t capacity)
{ uint64_t mask; status(name, written_query(flags, base, size, capacity, &mask), BAD_PARAMETER); }
static void written_touch(unsigned page, unsigned char value)
{ *(volatile unsigned char *)(written_base + page * 4096 + 9) = value; }
static void write_watch_case(void)
{
    void *base = 0; size_t size = 8 * 4096; HANDLE file = 0;
    IO_STATUS_BLOCK iosb = untouched(); int64_t start = 0;
    status("written-allocate", NtAllocateVirtualMemory(CURRENT_PROCESS, &base, 0, &size, 0x203000, PAGE_RW),
           SUCCESS);
    written_base = base;
    eq("written-zero", "byte", *(volatile unsigned char *)(written_base + 2 * 4096), 0);
    written_pages("written-new", 0, 0, size, 8, 0);
    written_touch(3, 3); written_touch(1, 1);
    status("written-file-open", open_path("\\SystemRoot\\System32\\file_acceptance.exe", &file, 1, 1), SUCCESS);
    status("written-file-read", NtReadFile(file, 0, 0, 0, &iosb, written_base + 5 * 4096, 2, &start, 0), SUCCESS);
    status("written-file-close", NtClose(file), SUCCESS);
    eq("written-file-read", "bytes", written_base[5 * 4096] | written_base[5 * 4096 + 1] << 8, 0x5a4d);
    written_pages("written-first", 0, 0, size, 8, 0x2a);
    written_pages("written-reset", 1, 0, size, 8, 0x2a);
    written_pages("written-after-reset", 0, 0, size, 8, 0);
    written_touch(3, 4);
    eq("written-kept", "bytes", written_base[4096 + 9] | written_base[3 * 4096 + 9] << 8, 0x0401);
    written_pages("written-again", 0, 0, size, 8, 0x08);
    /* Bytes 16 of page 2 to 15 of page 3, so both pages. */
    written_pages("written-part", 0, 2 * 4096 + 16, 4096, 8, 0x08);
    written_pages("written-other-part", 0, 4 * 4096, 4 * 4096, 8, 0);
    written_touch(0, 1); written_touch(1, 1);
    written_pages("written-limited", 1, 0, size, 1, 0x01);
    written_pages("written-rest", 0, 0, size, 8, 0x0a);
    status("written-reset-all", NtResetWriteWatch(CURRENT_PROCESS, base, size), SUCCESS);
    written_pages("written-none", 0, 0, size, 8, 0);
    /* Changing protection writes nothing, and does not lose the next write. */
    eq("written-protect", "old", protect(written_base + 6 * 4096, 2), PAGE_RW);
    eq("written-unprotect", "old", protect(written_base + 6 * 4096, PAGE_RW), 2);
    written_pages("written-protected", 0, 0, size, 8, 0);
    written_touch(6, 1);
    written_pages("written-after-protect", 0, 0, size, 8, 0x40);

    written_refused("written-bad-flags", 2, base, size, 8);
    written_refused("written-no-room", 0, base, size, 0);
    written_refused("written-empty", 0, base, 0, 8);
    written_refused("written-past-end", 0, base, size + 1, 8);
    void *plain = 0; size_t plain_size = 4096;
    status("written-plain", NtAllocateVirtualMemory(CURRENT_PROCESS, &plain, 0, &plain_size, 0x3000, PAGE_RW),
           SUCCESS);
    written_refused("written-unwatched", 0, plain, 4096, 8);
    status("written-reset-unwatched", NtResetWriteWatch(CURRENT_PROCESS, plain, 4096), BAD_PARAMETER);
    status("written-plain-free", NtFreeVirtualMemory(CURRENT_PROCESS, &plain, &plain_size, 0x8000), SUCCESS);

    void *half = written_base + 4 * 4096; size_t half_size = 4 * 4096;
    written_touch(2, 1);
    status("written-half-free", NtFreeVirtualMemory(CURRENT_PROCESS, &half, &half_size, 0x8000), SUCCESS);
    written_pages("written-half", 0, 0, 4 * 4096, 8, 0x04);
    written_refused("written-half-end", 0, base, 5 * 4096, 8);
    size = 0;
    status("written-free", NtFreeVirtualMemory(CURRENT_PROCESS, &base, &size, 0x8000), SUCCESS);
    ++completed;
}

/* One transfer to and from separate pages, for a file opened unbuffered and asynchronous. */
static NTSTATUS segment_open(HANDLE *file, uint32_t disposition, uint32_t options)
{
    uint16_t units[64]; UNICODE_STRING name = string("\\SystemRoot\\Fonts\\ntos-segments.tmp", units);
    OBJECT_ATTRIBUTES attrs = attributes(0, &name); IO_STATUS_BLOCK iosb = untouched();
    return NtCreateFile(file, 0x110003, &attrs, &iosb, 0, 0, 7, disposition, NON_DIRECTORY | options, 0, 0);
}
static void segment_done(const char *name, NTSTATUS returned, HANDLE event, IO_STATUS_BLOCK *iosb)
{
    if (returned == (NTSTATUS)0x103) returned = NtWaitForSingleObject(event, 0, 0);
    status(name, returned, SUCCESS);
    eq(name, "iosb", (uint32_t)iosb->Status, 0);
    eq(name, "bytes", iosb->Information, 0x2200);
}
static void segment_case(void)
{
    void *base = 0; size_t size = 8 * 4096; HANDLE file = 0, other = 0, event = 0;
    IO_STATUS_BLOCK iosb = untouched(); int64_t start = 0;
    status("segments-memory", NtAllocateVirtualMemory(CURRENT_PROCESS, &base, 0, &size, 0x203000, PAGE_RW), SUCCESS);
    unsigned char *pages = written_base = base;
    status("segments-event", NtCreateEvent(&event, 0x1f0003, 0, 0, 0), SUCCESS);
    status("segments-create", segment_open(&file, 2, 8), SUCCESS);
    fill(pages, 4096, 0x10); fill(pages + 4096, 4096, 0x11); fill(pages + 2 * 4096, 4096, 0x12);
    void *gather[] = {pages + 2 * 4096, pages, pages + 4096};
    segment_done("segments-gather", NtWriteFileGather(file, event, 0, 0, &iosb, gather, 0x2200, &start, 0),
                 event, &iosb);
    unsigned char *flat = pages + 5 * 4096;
    segment_done("segments-flat", NtReadFile(file, event, 0, 0, &iosb, flat, 0x2200, &start, 0), event, &iosb);
    eq("segments-flat", "order", (uint64_t)flat[0] << 32 | (uint64_t)flat[0xfff] << 24 | flat[0x1000] << 16
       | flat[0x1fff] << 8 | flat[0x21ff], 0x1212101011u);
    fill(pages, 4 * 4096, 0xee);
    status("segments-watch-reset", NtResetWriteWatch(CURRENT_PROCESS, base, size), SUCCESS);
    void *scatter[] = {pages + 3 * 4096, pages + 4096, pages};
    segment_done("segments-scatter", NtReadFileScatter(file, event, 0, 0, &iosb, scatter, 0x2200, &start, 0),
                 event, &iosb);
    written_pages("segments-written", 0, 0, size, 8, 0x0b);
    eq("segments-scatter", "order", (uint64_t)pages[3 * 4096] << 32 | (uint64_t)pages[3 * 4096 + 0xfff] << 24
       | pages[4096] << 16 | pages[4096 + 0xfff] << 8 | pages[0x1ff], 0x1212101011u);
    eq("segments-scatter", "rest", pages[0x200] << 8 | pages[2 * 4096], 0xeeee);

    void *bent[] = {pages, pages + 4096 + 8};
    status("segments-bent", NtReadFileScatter(file, event, 0, 0, &iosb, bent, 0x2000, &start, 0), BAD_PARAMETER);
    void *closed[] = {pages, pages + 4 * 4096};
    eq("segments-protect", "old", protect(pages + 4 * 4096, 2), PAGE_RW);
    status("segments-readonly", NtReadFileScatter(file, event, 0, 0, &iosb, closed, 0x2000, &start, 0), AV);
    status("segments-no-list", NtWriteFileGather(file, event, 0, 0, &iosb, 0, 0x1000, &start, 0), AV);
    status("segments-buffered-open", segment_open(&other, 1, 0), SUCCESS);
    status("segments-buffered", NtReadFileScatter(other, event, 0, 0, &iosb, scatter, 0x1000, &start, 0), BAD_PARAMETER);
    status("segments-buffered-close", NtClose(other), SUCCESS);
    status("segments-waiting-open", segment_open(&other, 1, 8 | SYNC_NONALERT), SUCCESS);
    status("segments-waiting", NtWriteFileGather(other, event, 0, 0, &iosb, gather, 0x1000, &start, 0), BAD_PARAMETER);
    status("segments-waiting-close", NtClose(other), SUCCESS);
    status("segments-remove", set_delete(file), SUCCESS);
    status("segments-close", NtClose(file), SUCCESS);
    status("segments-event-close", NtClose(event), SUCCESS);
    size = 0;
    status("segments-free", NtFreeVirtualMemory(CURRENT_PROCESS, &base, &size, 0x8000), SUCCESS);
    ++completed;
}

/* Descriptors a server keeps for its own objects. This process runs as LocalSystem. */
typedef struct { uint8_t type, inherit, flags; uint32_t mask; const void **sid; } ACE_DATA;
_Static_assert(sizeof(ACE_DATA) == 16 && offsetof(ACE_DATA, mask) == 4, "AMD64 RTL_ACE_DATA");

/* The control word, and the only entry of the DACL as type, flags, mask and first trustee RID. */
static void private_security(const char *name, const unsigned char *sd, uint32_t owner, uint64_t entry)
{
    uint32_t dacl = *(const uint32_t *)(sd + 16);
    eq(name, "control", *(const uint16_t *)(sd + 2), 0x8004);
    eq(name, "owner", *(const uint32_t *)(sd + *(const uint32_t *)(sd + 4) + 8), owner);
    eq(name, "aces", *(const uint16_t *)(sd + dacl + 4), 1);
    const unsigned char *ace = sd + dacl + 8;
    eq(name, "ace", (uint64_t)ace[0] << 56 | (uint64_t)ace[1] << 48
       | (uint64_t)*(const uint32_t *)(ace + 4) << 8 | ace[16], entry);
}
static void private_security_case(void)
{
    static const unsigned char system[12] = {1, 1, 0, 0, 0, 0, 0, 5, 18};
    static const unsigned char service[12] = {1, 1, 0, 0, 0, 0, 0, 5, 19};
    static const uint32_t mapping[4] = {0x20001, 0x20002, 0x20004, 0xf0007};
    const void *trustee = service; void *parent = 0, *child = 0, *change = 0; HANDLE token = 0;
    ACE_DATA ace = {0, 1, 0, 0x10000000, &trustee};
    status("private-create", RtlCreateUserSecurityObject(&ace, 1, system, system, 0, mapping, &parent), SUCCESS);
    private_security("private-create", parent, 18, 0x100000f000713);
    ace.inherit = 0x20;
    status("private-bad-flags", RtlCreateAndSetSD(&ace, 1, system, system, &change), BAD_PARAMETER);

    ace.inherit = 1; ace.mask = 0x80000000;
    status("private-parent", RtlCreateAndSetSD(&ace, 1, system, system, &change), SUCCESS);
    status("private-token", NtOpenProcessToken(CURRENT_PROCESS, 8, &token), SUCCESS);
    status("private-inherit", RtlNewSecurityObject(change, 0, &child, 0, token, mapping), SUCCESS);
    /* LocalSystem's objects belong to the Administrators. */
    private_security("private-inherit", child, 32, 0x2000113);

    uint64_t old = 0, now = 0; void *again = change;
    status("private-instance", RtlNewInstanceSecurityObject(0, 0, &old, &now, change, 0, &again, 0,
                                                            token, mapping), SUCCESS);
    eq("private-instance", "made", again != 0 && now != 0, 1);
    status("private-instance-delete", RtlDeleteSecurityObject(&again), SUCCESS);
    status("private-instance-same", RtlNewInstanceSecurityObject(0, 0, &now, &old, change, 0, &again, 0,
                                                                 token, mapping), SUCCESS);
    eq("private-instance-same", "made", again != 0 || now != old, 0);

    status("private-set", RtlSetSecurityObject(4, parent, &child, mapping, 0), SUCCESS);
    private_security("private-set", child, 32, 0x100000f000713);
    status("private-set-owner", RtlSetSecurityObject(1, parent, &child, mapping, 0), NO_TOKEN);
    status("private-set-own", RtlSetSecurityObject(1, parent, &child, mapping, token), SUCCESS);
    status("private-delete", RtlDeleteSecurityObject(&child), SUCCESS);
    status("private-parent-delete", RtlDeleteSecurityObject(&parent), SUCCESS);
    status("private-change-delete", RtlDeleteSecurityObject(&change), SUCCESS);
    status("private-token-close", NtClose(token), SUCCESS);
    ++completed;
}

/* ntdll's own routines, which no service answers for. */
int _fltused;
static uint64_t bits(double value)
{
    union { double value; uint64_t bits; } both = {value};
    return both.bits;
}
/* Two names as long as a C++ compiler makes them, which differ in the last character alone. */
#define TWENTY "abcdefghij0123456789"
#define LONG_NAME TWENTY TWENTY TWENTY TWENTY TWENTY TWENTY TWENTY
__declspec(dllexport) int long_name_a(void) __asm__(LONG_NAME "a");
__declspec(dllexport) int long_name_b(void) __asm__(LONG_NAME "b");
int long_name_a(void) { return 1; }
int long_name_b(void) { return 2; }
__asm__(".section .drectve,\"yn\"\n.ascii \" /EXPORT:forwarded_close=ntdll.NtClose\"\n.text");
extern char __ImageBase;
static void export_name(const char *record, const char *text, const void *address, const void *own)
{
    size_t length = 0; while (text[length]) ++length;
    ANSI_STRING name = {(uint16_t)length, (uint16_t)(length + 1), text}; void *found = 0;
    status(record, LdrGetProcedureAddress(&__ImageBase, &name, 0, &found), SUCCESS);
    eq(record, "address", found == address, 1);
    eq(record, "own", RtlFindExportedRoutineByName(&__ImageBase, text) == own, 1);
}
static void library_case(void)
{
    export_name("library-long-name-a", LONG_NAME "a", (void *)long_name_a, (void *)long_name_a);
    export_name("library-long-name-b", LONG_NAME "b", (void *)long_name_b, (void *)long_name_b);
    export_name("library-forwarded", "forwarded_close", (void *)NtClose, 0);

    eq("library-math", "sin", bits(sin(3.0)), 0x3fc210386db6d55b);
    eq("library-math", "cos", bits(cos(100.0)), 0x3feb981dbf665fdf);
    eq("library-math", "floor", bits(floor(1e300)), 0x7e37e43c8800759c);
    eq("library-math", "ceil", bits(ceil(-0.5)), 0x8000000000000000);
    eq("library-math", "fabs", bits(fabs(-0.0)), 0);

    /* The third entry is the creator's: for LocalSystem, the Administrators. */
    unsigned char *acl = 0;
    status("library-pipe-acl", RtlDefaultNpAcl((void **)&acl), SUCCESS);
    const unsigned char *ace = acl + 8;
    for (int i = 0; i < 2; ++i) ace += *(const uint16_t *)(ace + 2);
    eq("library-pipe-acl", "aces", *(const uint16_t *)(acl + 4), 5);
    eq("library-pipe-acl", "creator", (uint64_t)*(const uint32_t *)(ace + 4) << 8 | ace[16], 0x1000000020);

    static const uint32_t change_notify = 23, unknown = 37, create_token = 2;
    HANDLE process = 0, token = 0; uint32_t left[4] = {0}, length = 0;
    status("library-token", NtOpenProcessToken(CURRENT_PROCESS, 2, &process), SUCCESS);
    status("library-token-copy", NtDuplicateToken(process, 0x28, 0, 0, 1, &token), SUCCESS);
    status("library-privilege-unknown", RtlRemovePrivileges(token, &unknown, 1), BAD_PARAMETER);
    status("library-privileges", RtlRemovePrivileges(token, &change_notify, 1), SUCCESS);
    status("library-privileges-left", NtQueryInformationToken(token, 3, left, sizeof(left), &length), SUCCESS);
    eq("library-privileges-left", "count", left[0], 1);
    eq("library-privileges-left", "privilege", left[1], change_notify);
    status("library-privilege-missing", RtlRemovePrivileges(token, &create_token, 1), (NTSTATUS)0x106);
    status("library-token-copy-close", NtClose(token), SUCCESS);
    status("library-token-close", NtClose(process), SUCCESS);
    ++completed;
}

/* A module is known by the whole path of its file and by its real base name. A request without a
   path names the first module with that base name, a request with one names that file only. */
static uint16_t module_text[3][400], module_library[8192];
static UNICODE_STRING joined(int slot, const uint16_t *first, const uint16_t *then)
{
    uint16_t *text = module_text[slot]; size_t n = 0;
    while (*first) text[n++] = *first++;
    while (*then) text[n++] = *then++;
    text[n] = 0;
    UNICODE_STRING result = {(uint16_t)(n * 2), (uint16_t)(n * 2 + 2), text}; return result;
}
#define MODULE_LONG u"\\ntos-M\u00f6dule-\u0424\u0430\u0439\u043b\u044b-012345678901234567890123456789012345678901234567"
static const uint16_t *const module_directories[] = {
    MODULE_LONG, MODULE_LONG MODULE_LONG, MODULE_LONG MODULE_LONG MODULE_LONG};
static const uint16_t *const module_files[] = {
    MODULE_LONG MODULE_LONG MODULE_LONG u"\\\u00dcbung.dll", MODULE_LONG u"\\\u00fcbung.dll",
    MODULE_LONG u"\\ntos-plain.drv"};
static NTSTATUS module_open(const uint16_t *name, HANDLE *file, uint32_t access, uint32_t disposition, uint32_t options)
{
    UNICODE_STRING path = joined(0, u"\\SystemRoot", name); IO_STATUS_BLOCK iosb;
    OBJECT_ATTRIBUTES oa = attributes(0, &path);
    return NtCreateFile(file, access | SYNC, &oa, &iosb, 0, 0x80, 7, disposition, options | SYNC_NONALERT, 0, 0);
}
static UNICODE_STRING module_path(int slot, const uint16_t *name)
{ return joined(slot, (const uint16_t *)0x7ffe0030, name); }
static int same_text(const UNICODE_STRING *text, const uint16_t *expected)
{
    size_t n = 0; while (expected[n]) ++n;
    return text->Length == n * 2 && same(text->Buffer, expected, n * 2);
}
/* The record of `module` in the load-order list of the PEB. */
static const unsigned char *module_entry(const void *module)
{
    const unsigned char *peb; __asm__("movq %%gs:0x60, %0" : "=r"(peb));
    const unsigned char *head = *(unsigned char *const *)(peb + 0x18) + 0x10;
    const unsigned char *entry = *(unsigned char *const *)head;
    while (entry != head && *(void *const *)(entry + 0x30) != module) entry = *(unsigned char *const *)entry;
    if (entry == head) fail();
    return entry;
}
static void module_named(const char *record, const void *module, const uint16_t *path, const uint16_t *base)
{
    const unsigned char *entry = module_entry(module);
    eq(record, "path", same_text((const UNICODE_STRING *)(entry + 0x48), path), 1);
    eq(record, "base", same_text((const UNICODE_STRING *)(entry + 0x58), base), 1);
}
static void *module_load(const char *record, UNICODE_STRING name)
{ void *module = 0; status(record, LdrLoadDll(0, 0, &name, &module), SUCCESS); return module; }
static void *module_handle(const char *record, UNICODE_STRING name, NTSTATUS expected)
{ void *module = 0; status(record, LdrGetDllHandle(0, 0, &name, &module), expected); return module; }
static void module_name_case(void)
{
    HANDLE file = 0; IO_STATUS_BLOCK iosb = untouched(); int64_t start = 0;
    status("module-source", module_open(u"\\System32\\kbdbu.dll", &file, 1, 1, NON_DIRECTORY), SUCCESS);
    status("module-source-read", NtReadFile(file, 0, 0, 0, &iosb, module_library, sizeof(module_library), &start, 0), SUCCESS);
    status("module-source-close", NtClose(file), SUCCESS);
    unsigned made = 0;
    for (int i = 0; i < 3; ++i) {
        if (module_open(module_directories[i], &file, 1, 2, DIRECTORY)) break;
        NtClose(file); ++made;
    }
    for (int i = 0; i < 3; ++i) {
        IO_STATUS_BLOCK written;
        if (module_open(module_files[i], &file, 2, 2, NON_DIRECTORY)) break;
        if (!NtWriteFile(file, 0, 0, 0, &written, module_library, (uint32_t)iosb.Information, &start, 0)) ++made;
        NtClose(file);
    }
    eq("module-files", "made", made, 6);

    void *first = module_load("module-long", module_path(1, module_files[0]));
    module_named("module-long", first, module_text[1], u"\u00dcbung.dll");
    eq("module-base", "same", module_handle("module-base", joined(2, u"\u00fcBUNG", u""), SUCCESS) == first, 1);
    module_handle("module-other-before", module_path(1, module_files[1]), (NTSTATUS)0xc0000135u);
    void *other = module_load("module-other", module_path(1, module_files[1]));
    eq("module-other", "new", other != first, 1);
    module_named("module-other", other, module_text[1], u"\u00fcbung.dll");
    eq("module-again", "same", module_load("module-again", module_path(1, module_files[0])) == first, 1);
    eq("module-dots", "same", module_load("module-dots",
        joined(1, module_path(2, module_directories[0]).Buffer, u"\\x\\..\\\u00dcBUNG.DLL")) == other, 1);
    void *driver = module_load("module-extension", module_path(1, module_files[2]));
    module_named("module-extension", driver, module_text[1], u"ntos-plain.drv");

    void *ntdll = module_handle("module-system", joined(1, u"NTDLL", u""), SUCCESS);
    module_named("module-system", ntdll, module_path(1, u"\\System32\\ntdll.dll").Buffer, u"ntdll.dll");
    const unsigned char *program = module_entry(&__ImageBase);
    eq("module-program", "base", name_ends_with(*(unsigned char *const *)(program + 0x60),
        *(const uint16_t *)(program + 0x58), "file_acceptance.exe"), 1);
    eq("module-program", "same", module_handle("module-program", joined(1, u"FILE_acceptance.exe", u""), SUCCESS)
        == (void *)&__ImageBase, 1);

    status("module-dots-unload", LdrUnloadDll(other), SUCCESS);
    status("module-other-unload", LdrUnloadDll(other), SUCCESS);
    module_handle("module-other-after", module_path(1, module_files[1]), (NTSTATUS)0xc0000135u);
    status("module-again-unload", LdrUnloadDll(first), SUCCESS);
    status("module-long-unload", LdrUnloadDll(first), SUCCESS);
    status("module-extension-unload", LdrUnloadDll(driver), SUCCESS);
    unsigned removed = 0;
    for (int i = 2; i >= 0; --i)
        if (!module_open(module_files[i], &file, 0x10000, 1, NON_DIRECTORY | DELETE_ON_CLOSE) && !NtClose(file)) ++removed;
    for (int i = 2; i >= 0; --i)
        if (!module_open(module_directories[i], &file, 0x10000, 1, DIRECTORY | DELETE_ON_CLOSE) && !NtClose(file)) ++removed;
    eq("module-files", "removed", removed, 6);
    ++completed;
}
/* An image section tells a DOS or 16-bit program, a broken image and any other file apart. */
static void image_kind_case(void)
{
    static const struct { const char *name; uint16_t size, at; uint32_t magic, more; uint32_t expected; } kinds[] = {
        {"kind-empty", 0, 0, 0, 0, 0xc0000020u},
        {"kind-text", 0x200, 0, 0, 0, 0xc000012fu},
        {"kind-short", 0x3f, 0x40, 0, 0, 0xc000012fu},
        {"kind-dos", 0x200, 0x40, 0, 0, 0xc0000130u},
        {"kind-outside", 0x200, 0x7000, 0, 0, 0xc0000130u},
        {"kind-os2", 0x200, 0x40, 0x454e, 1, 0xc000011bu},
        {"kind-win16", 0x200, 0x40, 0x454e, 2, 0xc0000131u},
        {"kind-machine", 0x200, 0x40, 0x4550, 0, 0xc000007bu},
    };
    static unsigned char bytes[0x200];
    unsigned made = 0, removed = 0, count = sizeof(kinds) / sizeof(*kinds);
    for (unsigned i = 0; i < count; ++i) {
        HANDLE file = 0, section = 0; IO_STATUS_BLOCK iosb; int64_t start = 0;
        fill(bytes, sizeof(bytes), 0);
        if (kinds[i].at) { bytes[0] = 'M'; bytes[1] = 'Z'; }
        bytes[0x3c] = (unsigned char)kinds[i].at; bytes[0x3d] = (unsigned char)(kinds[i].at >> 8);
        bytes[0x40] = (unsigned char)kinds[i].magic; bytes[0x41] = (unsigned char)(kinds[i].magic >> 8);
        bytes[0x76] = (unsigned char)kinds[i].more;
        made += !module_open(u"\\ntos-kind.bin", &file, 0x23, 5, NON_DIRECTORY)
            && (!kinds[i].size || !NtWriteFile(file, 0, 0, 0, &iosb, bytes, kinds[i].size, &start, 0));
        status(kinds[i].name, image_section(&section, file), (NTSTATUS)kinds[i].expected);
        (void)NtClose(file);
        removed += !module_open(u"\\ntos-kind.bin", &file, 0x10000, 1, NON_DIRECTORY | DELETE_ON_CLOSE) && !NtClose(file);
    }
    eq("kind-files", "made", made, count);
    eq("kind-files", "removed", removed, count);
    HANDLE directory = 0, section = 0;
    status("kind-directory-open", module_open(u"\\System32", &directory, 0x21, 1, DIRECTORY), SUCCESS);
    status("kind-directory", image_section(&section, directory), (NTSTATUS)0xc0000020u);
    (void)NtClose(directory);
    ++completed;
}

/* A process has as many allocations and page protections as its memory allows (#1581). */
#define REGIONS 2000
static void *region[REGIONS];

static void region_count_case(void) {
    uint64_t count = 0;
    for (uint32_t i = 0; i < REGIONS; ++i) {
        size_t size = 0x1000;
        region[i] = 0;
        if (NtAllocateVirtualMemory(CURRENT_PROCESS, &region[i], 0, &size, 0x3000, PAGE_RW) != SUCCESS) break;
        *(volatile uint32_t *)region[i] = i + 1;
        ++count;
    }
    eq("many-regions", "made", count, REGIONS);
    count = 0;
    for (uint32_t i = 0; i < REGIONS; ++i) count += *(volatile uint32_t *)region[i] == i + 1;
    eq("many-regions", "kept", count, REGIONS);
    count = 0;
    for (uint32_t i = 0; i < REGIONS; ++i) {
        size_t size = 0;
        count += NtFreeVirtualMemory(CURRENT_PROCESS, &region[i], &size, 0x8000) == SUCCESS;
    }
    eq("many-regions", "freed", count, REGIONS);

    void *pages = 0;
    size_t bytes = REGIONS * 0x1000;
    status("many-protections", NtAllocateVirtualMemory(CURRENT_PROCESS, &pages, 0, &bytes, 0x3000, PAGE_RW), SUCCESS);
    /* Every second page is read-only, then every page is made so and says what it was. */
    count = 0;
    for (uint32_t i = 0; i < REGIONS; i += 2) {
        void *page = (char *)pages + i * 0x1000;
        size_t size = 0x1000;
        uint32_t old = 0;
        count += NtProtectVirtualMemory(CURRENT_PROCESS, &page, &size, PAGE_R, &old) == SUCCESS && old == PAGE_RW;
    }
    eq("many-protections", "set", count, REGIONS / 2);
    count = 0;
    for (uint32_t i = 0; i < REGIONS; ++i) {
        void *page = (char *)pages + i * 0x1000;
        size_t size = 0x1000;
        uint32_t old = 0;
        count += NtProtectVirtualMemory(CURRENT_PROCESS, &page, &size, PAGE_R, &old) == SUCCESS
            && old == (i % 2 == 0 ? PAGE_R : PAGE_RW);
    }
    eq("many-protections", "kept", count, REGIONS);
    bytes = 0;
    status("many-protections-free", NtFreeVirtualMemory(CURRENT_PROCESS, &pages, &bytes, 0x8000), SUCCESS);
    ++completed;
}

/* A process loads any number of modules, and each leaves when it is freed. */
enum { MODULES = 520 };
static UNICODE_STRING many_path(int slot, unsigned module)
{
    static uint16_t name[] = u"\\ntos-many-000.dll";
    name[11] = (uint16_t)('0' + module / 100); name[12] = (uint16_t)('0' + module / 10 % 10);
    name[13] = (uint16_t)('0' + module % 10);
    return slot ? module_path(slot, name) : joined(0, name, u"");
}
static unsigned listed_modules(void)
{
    const unsigned char *peb; __asm__("movq %%gs:0x60, %0" : "=r"(peb));
    const unsigned char *head = *(unsigned char *const *)(peb + 0x18) + 0x10;
    unsigned count = 0;
    for (const unsigned char *entry = *(unsigned char *const *)head; entry != head;
         entry = *(unsigned char *const *)entry) ++count;
    return count;
}
static void module_count_case(void)
{
    static void *modules[MODULES]; static uint16_t name[24];
    HANDLE file = 0; IO_STATUS_BLOCK iosb = untouched(); int64_t start = 0;
    status("many-source", module_open(u"\\System32\\kbdbu.dll", &file, 1, 1, NON_DIRECTORY), SUCCESS);
    status("many-source-read", NtReadFile(file, 0, 0, 0, &iosb, module_library, sizeof(module_library), &start, 0), SUCCESS);
    status("many-source-close", NtClose(file), SUCCESS);
    unsigned before = listed_modules(), made = 0, loaded = 0, found = 0, freed = 0, removed = 0;
    for (unsigned i = 0; i < MODULES; ++i) {
        IO_STATUS_BLOCK written; UNICODE_STRING path = many_path(0, i);
        for (size_t n = 0; n <= path.Length / 2; ++n) name[n] = path.Buffer[n];
        if (module_open(name, &file, 2, 5, NON_DIRECTORY)) break;
        if (!NtWriteFile(file, 0, 0, 0, &written, module_library, (uint32_t)iosb.Information, &start, 0)) ++made;
        NtClose(file);
    }
    eq("many-files", "made", made, MODULES);
    for (; loaded < MODULES; ++loaded) {
        UNICODE_STRING path = many_path(1, loaded);
        if (LdrLoadDll(0, 0, &path, &modules[loaded])) break;
    }
    eq("many-modules", "loaded", loaded, MODULES);
    eq("many-modules", "listed", listed_modules() - before, MODULES);
    for (unsigned i = 0; i < MODULES; ++i) {
        UNICODE_STRING path = many_path(1, i); void *module = 0;
        if (!LdrGetDllHandle(0, 0, &path, &module) && module == modules[i]) ++found;
    }
    eq("many-modules", "found", found, MODULES);
    for (unsigned i = 0; i < MODULES; ++i) if (!LdrUnloadDll(modules[i])) ++freed;
    eq("many-modules", "freed", freed, MODULES);
    eq("many-modules", "left", listed_modules() - before, 0);
    for (unsigned i = 0; i < MODULES; ++i) {
        UNICODE_STRING path = many_path(0, i);
        for (size_t n = 0; n <= path.Length / 2; ++n) name[n] = path.Buffer[n];
        if (!module_open(name, &file, 0x10000, 1, NON_DIRECTORY | DELETE_ON_CLOSE) && !NtClose(file)) ++removed;
    }
    eq("many-files", "removed", removed, MODULES);
    ++completed;
}

/* A DLL with static TLS can be loaded at any time, and then every thread has its own copy of the
   data. kbdbu.dll has none, so its copies here get a TLS directory and an entry point. */
enum { TLS_DIRECTORY = 0x2d20, TLS_TEMPLATE = 0x2d50, TLS_INDEX = 0x2d60, TLS_LIBRARIES = 20 };
static void store(unsigned char *at, uint64_t value, unsigned bytes)
{
    while (bytes--) { *at++ = (unsigned char)value; value >>= 8; }
}
/* Change the copy of kbdbu.dll in `module_library`: it imports the first function of `first` and, if
   given, `second`. With `forward` its own first function is that one of another DLL. */
static void change_library(const char *first, const char *second, const char *forward)
{
    const char *const names[] = {first, second, forward};
    unsigned char *image = (unsigned char *)module_library, *pe = image + u32(image + 0x3c);
    unsigned char *data = pe + 24 + (pe[20] | pe[21] << 8) + 40, *at = image + u32(data + 20) - u32(data + 12);
    store(data + 8, 0xe00, 4); store(data + 36, 0xe0000060u, 4);
    for (int n = 0; n < 0xa0; ++n) at[0x2d20 + n] = 0;
    store(at + 0x2d60, 1ull << 63 | 1, 8);
    for (int n = 0; n < 3; ++n) {
        for (int unit = 0; names[n] && names[n][unit]; ++unit) at[0x2d90 + n * 16 + unit] = (unsigned char)names[n][unit];
        if (n == 2 || !names[n]) continue;
        unsigned char *descriptor = at + 0x2d20 + n * 20;
        store(descriptor, 0x2d60, 4); store(descriptor + 12, 0x2d90 + n * 16, 4); store(descriptor + 16, 0x2d70 + n * 16, 4);
        store(at + 0x2d70 + n * 16, 1ull << 63 | 1, 8);
    }
    store(pe + 0x88 + 8, first ? 0x2d20 : 0, 4); store(pe + 0x8c + 8, first ? 60 : 0, 4);
    /* An export inside the export directory is a forwarder. */
    store(pe + 0x8c, 0x4e8, 4); store(at + 0x294a, forward ? 0x2db0 : 0x2cf0, 4);
}
static unsigned write_library(const uint16_t *name, uint32_t bytes)
{
    HANDLE file = 0; IO_STATUS_BLOCK written; int64_t start = 0;
    if (module_open(name, &file, 2, 5, NON_DIRECTORY)) return 0;
    unsigned made = !NtWriteFile(file, 0, 0, 0, &written, module_library, bytes, &start, 0);
    (void)NtClose(file);
    return made;
}
static unsigned remove_library(const uint16_t *name)
{
    HANDLE file = 0;
    return !module_open(name, &file, 0x10000, 1, NON_DIRECTORY | DELETE_ON_CLOSE) && !NtClose(file);
}
/* LdrLoadDll says why it can't load a DLL, also when another one imports it. */
static NTSTATUS load_failure(UNICODE_STRING name)
{
    void *module = (void *)1; NTSTATUS result = LdrLoadDll(0, 0, &name, &module);
    if (!result) LdrUnloadDll(module);
    return result;
}
static void module_failure_case(void)
{
    static const uint16_t *const files[] = {
        u"\\ntos-cut.dll", u"\\ntos-held.dll", u"\\ntos-wants-cut.dll", u"\\ntos-wants-none.dll"};
    HANDLE file = 0, held = 0; IO_STATUS_BLOCK iosb = untouched(); int64_t start = 0; unsigned made = 0, removed = 0;
    status("load-source", module_open(u"\\System32\\kbdbu.dll", &file, 1, 1, NON_DIRECTORY), SUCCESS);
    status("load-source-read", NtReadFile(file, 0, 0, 0, &iosb, module_library, sizeof(module_library), &start, 0), SUCCESS);
    status("load-source-close", NtClose(file), SUCCESS);
    made += write_library(files[0], 0x200) + write_library(files[1], (uint32_t)iosb.Information);
    change_library("ntos-cut.dll", 0, 0);
    made += write_library(files[2], (uint32_t)iosb.Information);
    change_library("ntos-none.dll", 0, 0);
    made += write_library(files[3], (uint32_t)iosb.Information);
    eq("load-files", "made", made, 4);
    status("load-none", load_failure(joined(1, u"ntos-none", u"")), (NTSTATUS)0xc0000135u);
    status("load-none-there", load_failure(module_path(1, u"\\ntos-none.dll")), (NTSTATUS)0xc0000135u);
    status("load-cut", load_failure(module_path(1, files[0])), (NTSTATUS)0xc000007bu);
    status("load-cut-found", load_failure(joined(1, u"ntos-cut", u"")), (NTSTATUS)0xc000007bu);
    /* A DLL of another machine is refused only if it has code; lz32.dll has none. */
    status("load-wrong-machine", load_failure(module_path(1, u"\\SysWOW64\\version.dll")), (NTSTATUS)0xc000007bu);
    status("load-directory", load_failure(module_path(1, u"\\System32\\drivers.")), (NTSTATUS)0xc00000bau);
    { UNICODE_STRING path = joined(0, u"\\SystemRoot", files[1]); OBJECT_ATTRIBUTES oa = attributes(0, &path);
      IO_STATUS_BLOCK opened;
      status("load-hold", NtCreateFile(&held, 1 | SYNC, &oa, &opened, 0, 0x80, 0, 1, NON_DIRECTORY | SYNC_NONALERT, 0, 0), SUCCESS); }
    status("load-held", load_failure(module_path(1, files[1])), (NTSTATUS)0xc0000043u);
    status("load-let-go", NtClose(held), SUCCESS);
    status("load-free", load_failure(module_path(1, files[1])), SUCCESS);
    status("load-import-cut", load_failure(module_path(1, files[2])), (NTSTATUS)0xc000007bu);
    status("load-import-none", load_failure(module_path(1, files[3])), (NTSTATUS)0xc0000135u);
    for (int i = 0; i < 4; ++i) removed += remove_library(files[i]);
    eq("load-files", "removed", removed, 4);
    ++completed;
}
/* The order of a load's calls: 1 loaded, 2 unloaded, 3 process attach, 4 process detach. */
static uint32_t load_calls; static int load_refused;
static int library_main(void *module, uint32_t reason, void *reserved)
{
    (void)module; (void)reserved;
    if (reason < 2) load_calls = load_calls << 4 | (reason ? 3 : 4);
    return !load_refused;
}
static void library_notification(uint32_t reason, const unsigned char *data, void *context)
{
    (void)context;
    load_calls = load_calls << 4 | reason;
    /* A DLL's entry point is the one in its loader entry. */
    if (reason == 1) *(void **)(module_entry(*(void *const *)(data + 0x18)) + 0x38) = (void *)library_main;
}
/* A load that fails takes back all it did. */
static void module_undo_case(void)
{
    static const uint16_t *const files[] = {
        u"\\ntos-needed.dll", u"\\ntos-undone.dll", u"\\ntos-target.dll", u"\\ntos-forward.dll"};
    HANDLE file = 0; IO_STATUS_BLOCK iosb = untouched(); int64_t start = 0; void *cookie = 0, *found = 0;
    unsigned made, removed = 0, before = listed_modules();
    status("undo-source", module_open(u"\\System32\\kbdbu.dll", &file, 1, 1, NON_DIRECTORY), SUCCESS);
    status("undo-source-read", NtReadFile(file, 0, 0, 0, &iosb, module_library, sizeof(module_library), &start, 0), SUCCESS);
    status("undo-source-close", NtClose(file), SUCCESS);
    uint32_t bytes = (uint32_t)iosb.Information;
    made = write_library(files[0], bytes) + write_library(files[2], bytes);
    change_library("ntos-needed.dll", "ntos-none.dll", 0);
    made += write_library(files[1], bytes);
    change_library(0, 0, "ntos-target.#1");
    made += write_library(files[3], bytes);
    eq("undo-files", "made", made, 4);

    status("undo-import", load_failure(module_path(1, files[1])), (NTSTATUS)0xc0000135u);
    eq("undo-import", "listed", listed_modules() - before, 0);
    void *needed = module_load("undo-needed", module_path(1, files[0]));
    status("undo-import-again", load_failure(module_path(1, files[1])), (NTSTATUS)0xc0000135u);
    eq("undo-import-again", "listed", listed_modules() - before, 1);
    status("undo-needed-unload", LdrUnloadDll(needed), SUCCESS);
    (void)module_handle("undo-needed-gone", module_path(1, files[0]), (NTSTATUS)0xc0000135u);

    status("undo-register", LdrRegisterDllNotification(0, (void *)library_notification, 0, &cookie), SUCCESS);
    load_calls = 0; load_refused = 1;
    status("undo-refused", load_failure(module_path(1, files[0])), (NTSTATUS)0xc0000142u);
    eq("undo-refused", "calls", load_calls, 0x1342);
    eq("undo-refused", "listed", listed_modules() - before, 0);

    load_calls = 0; load_refused = 0;
    void *forward = module_load("forward-load", module_path(1, files[3]));
    status("forward-address", LdrGetProcedureAddress(forward, 0, 1, &found), SUCCESS);
    eq("forward-address", "calls", load_calls, 0x1313);
    void *target = module_handle("forward-target", module_path(1, files[2]), SUCCESS);
    eq("forward-address", "offset", (uint64_t)((unsigned char *)found - (unsigned char *)target), 0x2cf0);
    status("forward-unload", LdrUnloadDll(forward), SUCCESS);
    status("forward-target-unload", LdrUnloadDll(target), SUCCESS);
    status("undo-unregister", LdrUnregisterDllNotification(cookie), SUCCESS);
    eq("undo-files", "listed", listed_modules() - before, 0);
    for (int i = 0; i < 4; ++i) removed += remove_library(files[i]);
    eq("undo-files", "removed", removed, 4);
    ++completed;
}

static void make_tls_library(unsigned char *file)
{
    unsigned char *pe = file + u32(file + 0x3c), *sections = pe + 24 + (pe[20] | pe[21] << 8);
    unsigned char *data = sections + 40, *relocations = sections + 120;
    unsigned char *at = file + u32(data + 20) - u32(data + 12);
    uint64_t base = *(uint64_t *)(pe + 0x30);
    store(data + 8, 0xe00, 4); store(data + 36, 0xe0000060u, 4);
    store(pe + 0x28, 0x2d10, 4); store(pe + 0x58, 0, 4);
    store(at + 0x2d10, 0xc300000001b8ull, 6);
    store(pe + 0x88 + 9 * 8, TLS_DIRECTORY, 4); store(pe + 0x8c + 9 * 8, 40, 4);
    store(at + TLS_DIRECTORY, base + TLS_TEMPLATE, 8);
    store(at + TLS_DIRECTORY + 8, base + TLS_INDEX, 8);
    store(at + TLS_DIRECTORY + 16, base + TLS_INDEX, 8);
    store(at + TLS_DIRECTORY + 24, 0, 8);
    store(at + TLS_DIRECTORY + 32, 16, 4); store(at + TLS_DIRECTORY + 36, 0, 4);
    store(at + TLS_TEMPLATE, 0x0123456789abcdefull, 8); store(at + TLS_TEMPLATE + 8, 77, 8);
    store(at + TLS_INDEX, ~0u, 4);
    unsigned char *added = file + u32(relocations + 20) + u32(relocations + 8);
    store(added, 0x2000, 4); store(added + 4, 16, 4);
    store(added + 8, 0xad30ad28ad20ull, 8);
    store(relocations + 8, u32(relocations + 8) + 16, 4);
    store(pe + 0x8c + 5 * 8, u32(pe + 0x8c + 5 * 8) + 16, 4);
}
static void *tls_modules[TLS_LIBRARIES];
/* The block of the current thread for a module. */
static uint64_t *tls_block(unsigned module)
{
    uint64_t **vector; __asm__ volatile("movq %%gs:0x58, %0" : "=r"(vector));
    return vector ? vector[u32((unsigned char *)tls_modules[module] + TLS_INDEX)] : 0;
}
static uint64_t tls_is_new(unsigned module)
{
    const uint64_t *block = tls_block(module);
    return block && block[0] == 0x0123456789abcdefull && block[1] == 77 && !block[2] && !block[3];
}
static uint64_t tls_new_in(unsigned first, unsigned end)
{
    uint64_t count = 0; for (; first < end; ++first) count += tls_is_new(first); return count;
}
static HANDLE tls_go, tls_done, tls_never;
static uint64_t tls_seen[6];
static void tls_step(void)
{
    if (NtSetEvent(tls_done, 0) || NtWaitForSingleObject(tls_go, 0, 0)) fail();
}
static NTSTATUS tls_worker(void *opaque)
{
    (void)opaque;
    tls_step();
    tls_seen[0] = tls_is_new(0); uint64_t *first = tls_block(0);
    if (first) first[2] = 1234;
    tls_step();
    tls_seen[1] = tls_new_in(1, 12); tls_seen[2] = first && tls_block(0) == first && first[2] == 1234;
    tls_step();
    tls_seen[3] = !tls_block(0);
    tls_step();
    tls_seen[4] = tls_is_new(0);
    tls_step();
    tls_seen[5] = tls_new_in(0, TLS_LIBRARIES);
    if (NtSetEvent(tls_done, 0)) fail();
    RtlExitUserThread(0);
    return 0;
}
static NTSTATUS tls_stuck(void *opaque)
{
    (void)opaque;
    if (NtSetEvent(tls_done, 0)) fail();
    (void)NtWaitForSingleObject(tls_never, 0, 0);
    return 0;
}
static NTSTATUS tls_late(void *opaque)
{
    *(uint64_t *)opaque = tls_new_in(0, TLS_LIBRARIES);
    RtlExitUserThread(0);
    return 0;
}
static NTSTATUS tls_await(HANDLE object)
{
    int64_t limit = -300000000ll; return NtWaitForSingleObject(object, 0, &limit);
}
static void tls_turn(const char *record)
{
    if (NtSetEvent(tls_go, 0)) fail();
    status(record, tls_await(tls_done), SUCCESS);
}
static uint64_t tls_load(unsigned first, unsigned end)
{
    uint64_t loaded = 0;
    for (; first < end; ++first) {
        UNICODE_STRING path = many_path(1, first);
        loaded += !LdrLoadDll(0, 0, &path, &tls_modules[first]);
    }
    return loaded;
}
static void static_tls_case(void)
{
    static uint16_t name[24];
    HANDLE file = 0, worker = 0, stuck = 0, late = 0; IO_STATUS_BLOCK iosb = untouched(); CLIENT_ID id;
    int64_t start = 0; uint64_t made = 0, freed = 0, removed = 0, all = 0;
    status("tls-go", NtCreateEvent(&tls_go, 0x001f0003u, 0, 1, 0), SUCCESS);
    status("tls-done", NtCreateEvent(&tls_done, 0x001f0003u, 0, 1, 0), SUCCESS);
    status("tls-never", NtCreateEvent(&tls_never, 0x001f0003u, 0, 1, 0), SUCCESS);
    status("tls-source", module_open(u"\\System32\\kbdbu.dll", &file, 1, 1, NON_DIRECTORY), SUCCESS);
    status("tls-source-read", NtReadFile(file, 0, 0, 0, &iosb, module_library, sizeof(module_library), &start, 0), SUCCESS);
    status("tls-source-close", NtClose(file), SUCCESS);
    make_tls_library((unsigned char *)module_library);
    for (unsigned i = 0; i < TLS_LIBRARIES; ++i) {
        IO_STATUS_BLOCK written; UNICODE_STRING path = many_path(0, i);
        for (size_t n = 0; n <= path.Length / 2; ++n) name[n] = path.Buffer[n];
        if (module_open(name, &file, 2, 5, NON_DIRECTORY)) break;
        made += !NtWriteFile(file, 0, 0, 0, &written, module_library, (uint32_t)iosb.Information, &start, 0);
        NtClose(file);
    }
    eq("tls-files", "made", made, TLS_LIBRARIES);
    status("tls-worker", RtlCreateUserThread(CURRENT_PROCESS, 0, 0, 0, 0, 0, tls_worker, 0, &worker, &id), SUCCESS);
    status("tls-worker-ready", tls_await(tls_done), SUCCESS);

    eq("tls-first", "loaded", tls_load(0, 1), 1);
    eq("tls-first", "own", tls_is_new(0), 1);
    uint64_t *first = tls_block(0); uint32_t index = u32((unsigned char *)tls_modules[0] + TLS_INDEX);
    first[2] = 99;
    tls_turn("tls-first-worker");
    eq("tls-first", "worker", tls_seen[0], 1);
    eq("tls-first", "kept", first[2], 99);

    /* More than the vector of a thread had room for. */
    eq("tls-more", "loaded", tls_load(1, 12), 11);
    eq("tls-more", "own", tls_new_in(1, 12), 11);
    eq("tls-more", "own-first", tls_block(0) == first && first[2] == 99, 1);
    tls_turn("tls-more-worker");
    eq("tls-more", "worker", tls_seen[1], 11);
    eq("tls-more", "worker-first", tls_seen[2], 1);

    /* An index is free again once its DLL is gone. */
    void *unloaded = tls_modules[0]; static unsigned char index_only[TLS_INDEX + 4];
    store(index_only + TLS_INDEX, index, 4);
    status("tls-unload", LdrUnloadDll(unloaded), SUCCESS);
    tls_modules[0] = index_only;
    eq("tls-unload", "own", !tls_block(0), 1);
    tls_turn("tls-unload-worker");
    eq("tls-unload", "worker", tls_seen[3], 1);
    eq("tls-again", "loaded", tls_load(0, 1), 1);
    eq("tls-again", "index", u32((unsigned char *)tls_modules[0] + TLS_INDEX) == index, 1);
    eq("tls-again", "own", tls_is_new(0), 1);
    tls_turn("tls-again-worker");
    eq("tls-again", "worker", tls_seen[4], 1);

    /* A terminated thread did not tell the loader. */
    status("tls-stuck", RtlCreateUserThread(CURRENT_PROCESS, 0, 0, 0, 0, 0, tls_stuck, 0, &stuck, &id), SUCCESS);
    status("tls-stuck-ready", tls_await(tls_done), SUCCESS);
    status("tls-stuck-end", NtTerminateThread(stuck, 0), SUCCESS);
    status("tls-stuck-ended", tls_await(stuck), SUCCESS);
    status("tls-stuck-close", NtClose(stuck), SUCCESS);
    eq("tls-all", "loaded", tls_load(12, TLS_LIBRARIES), TLS_LIBRARIES - 12);
    eq("tls-all", "own", tls_new_in(0, TLS_LIBRARIES), TLS_LIBRARIES);
    tls_turn("tls-all-worker");
    eq("tls-all", "worker", tls_seen[5], TLS_LIBRARIES);
    status("tls-worker-ended", tls_await(worker), SUCCESS);
    status("tls-worker-close", NtClose(worker), SUCCESS);
    status("tls-late", RtlCreateUserThread(CURRENT_PROCESS, 0, 0, 0, 0, 0, tls_late, &all, &late, &id), SUCCESS);
    status("tls-late-ended", tls_await(late), SUCCESS);
    status("tls-late-close", NtClose(late), SUCCESS);
    eq("tls-all", "late", all, TLS_LIBRARIES);

    for (unsigned i = 0; i < TLS_LIBRARIES; ++i) freed += !LdrUnloadDll(tls_modules[i]);
    eq("tls-all", "freed", freed, TLS_LIBRARIES);
    for (unsigned i = 0; i < TLS_LIBRARIES; ++i) {
        UNICODE_STRING path = many_path(0, i);
        for (size_t n = 0; n <= path.Length / 2; ++n) name[n] = path.Buffer[n];
        removed += !module_open(name, &file, 0x10000, 1, NON_DIRECTORY | DELETE_ON_CLOSE) && !NtClose(file);
    }
    eq("tls-files", "removed", removed, TLS_LIBRARIES);
    (void)NtClose(tls_go); (void)NtClose(tls_done); (void)NtClose(tls_never);
    ++completed;
}

/* A process has as many heaps as it wants, and every list of them names them all. */
enum { HEAPS = 40, HEAP_STOP = 20 };
static struct { void *all[HEAPS + 8]; uint32_t count, stop; } enumerated;
static NTSTATUS enumerate_heap(void *heap, void *context)
{
    if (context != &enumerated || enumerated.count == HEAPS + 8) fail();
    enumerated.all[enumerated.count++] = heap;
    return enumerated.count == enumerated.stop ? BAD_PARAMETER : SUCCESS;
}
static uint64_t same_heaps(void **first, void **second, uint32_t count)
{
    for (uint32_t i = 0; i < count; ++i) if (first[i] != second[i]) return 0;
    return 1;
}
static uint32_t busy_blocks(void *heap)
{
    _Alignas(8) unsigned char entry[64]; uint32_t busy = 0;
    fill(entry, sizeof(entry), 0);
    while (!RtlWalkHeap(heap, entry)) busy += entry[18] & 1;
    return busy;
}
/* Whether a file exists is all that the question leaves behind. */
static void file_exists_case(void *heap)
{
    enum { LAST_ERROR = 1234 };
    uint32_t found = 0, missing = 0, error = LAST_ERROR, before = busy_blocks(heap);
    __asm__ volatile("movl %0, %%gs:0x68" : : "r"(error));
    for (int i = 0; i < 10; ++i) {
        found += RtlDoesFileExists_U(u"C:\\Windows\\System32\\ntdll.dll") != 0;
        missing += RtlDoesFileExists_U(u"C:\\Windows\\System32\\ntos-none.dll") == 0;
    }
    __asm__ volatile("movl %%gs:0x68, %0" : "=r"(error));
    eq("file-exists", "found", found, 10);
    eq("file-exists", "missing", missing, 10);
    eq("file-exists", "last-error", error, LAST_ERROR);
    eq("file-exists", "kept-blocks", busy_blocks(heap) - before, 0);
}
static void heap_list_case(void)
{
    const unsigned char *peb; __asm__("movq %%gs:0x60, %0" : "=r"(peb));
    void *heaps[HEAPS], *all[HEAPS + 8]; uint32_t *blocks[HEAPS];
    uint32_t before = RtlGetProcessHeaps(0, 0);
    if (before > 8) fail();
    uint64_t made = 0, listed = 0, kept = 0, destroyed = 0;
    for (uint32_t i = 0; i < HEAPS; ++i) {
        heaps[i] = RtlCreateHeap(2, 0, 0, 0, 0, 0);
        blocks[i] = heaps[i] ? RtlAllocateHeap(heaps[i], 0, 64) : 0;
        if (!blocks[i]) break;
        *blocks[i] = i; ++made;
    }
    eq("heap-list", "made", made, HEAPS);
    eq("heap-list", "count", RtlGetProcessHeaps(HEAPS + 8, all) - before, HEAPS);
    eq("heap-list", "process-heap", all[0] == *(void *const *)(peb + 0x30), 1);
    for (uint32_t i = 0; i < HEAPS; ++i) {
        for (uint32_t j = 0; j < before + HEAPS; ++j) listed += all[j] == heaps[i];
        kept += *blocks[i] == i;
    }
    eq("heap-list", "listed", listed, HEAPS);
    eq("heap-list", "kept", kept, HEAPS);
    eq("heap-list", "peb-count", u32(peb + 0xe8) - before, HEAPS);
    eq("heap-list", "peb-room", u32(peb + 0xec) >= u32(peb + 0xe8), 1);
    eq("heap-list", "peb-same", same_heaps(all, *(void **const *)(peb + 0xf0), before + HEAPS), 1);
    status("heap-enumerate", RtlEnumProcessHeaps(enumerate_heap, &enumerated), SUCCESS);
    eq("heap-enumerate", "count", enumerated.count - before, HEAPS);
    eq("heap-enumerate", "same", same_heaps(all, enumerated.all, before + HEAPS), 1);
    enumerated.count = 0; enumerated.stop = HEAP_STOP;
    status("heap-enumerate-stop", RtlEnumProcessHeaps(enumerate_heap, &enumerated), BAD_PARAMETER);
    eq("heap-enumerate-stop", "count", enumerated.count, HEAP_STOP);
    for (uint32_t i = 0; i < HEAPS; i += 2) destroyed += RtlDestroyHeap(heaps[i]) == 0;
    for (uint32_t i = 1; i < HEAPS; i += 2) {
        destroyed += RtlAllocateHeap(heaps[i], 0, 64) != 0 && *blocks[i] == i
            && RtlDestroyHeap(heaps[i]) == 0;
    }
    eq("heap-list-empty", "destroyed", destroyed, HEAPS);
    eq("heap-list-empty", "count", RtlGetProcessHeaps(0, 0), before);
    file_exists_case(all[0]);
}

/* A private namespace is found by its boundary alone, by callers inside that boundary, until it is
   deleted or its last handle closes. */
static uint32_t *boundary(const char *text, unsigned char *sid)
{
    uint16_t units[32]; UNICODE_STRING name = string(text, units);
    void *made = RtlCreateBoundaryDescriptor(&name, 0);
    if (!made || RtlAddSIDToBoundaryDescriptor(&made, sid) != SUCCESS) fail();
    return made;
}
static void private_namespace_case(void)
{
    unsigned char administrators[16] = {1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0};
    unsigned char local_service[12] = {1, 1, 0, 0, 0, 0, 0, 5, 19, 0, 0, 0};
    uint32_t *mine = boundary("ntos-private", administrators);
    uint32_t *others = boundary("ntos-other", administrators);
    uint32_t *outside = boundary("ntos-private", local_service);
    OBJECT_ATTRIBUTES none = attributes(0, 0);
    HANDLE first = 0, second = 0, other = 0, reader = 0, again = 0, refused = 0, event = 0, opened = 0;
    const uint32_t all = 0x000f000f;

    status("namespace-absent", NtOpenPrivateNamespace(&refused, all, &none, mine), (NTSTATUS)0xc000003au);
    status("namespace-create", NtCreatePrivateNamespace(&first, 0x02000000, &none, mine), SUCCESS);
    status("namespace-collision", NtCreatePrivateNamespace(&refused, all, &none, mine), (NTSTATUS)0xc0000035u);
    status("namespace-outsider", NtCreatePrivateNamespace(&refused, all, &none, outside), ACCESS_DENIED);
    mine[0] = 2;
    status("namespace-damaged", NtOpenPrivateNamespace(&refused, all, &none, mine), (NTSTATUS)0xc000000du);
    mine[0] = 1;

    uint16_t units[16]; UNICODE_STRING name = string("Inside", units);
    OBJECT_ATTRIBUTES inside = attributes(first, &name);
    status("namespace-event", NtCreateEvent(&event, 0x001f0003, &inside, 0, 0), SUCCESS);
    status("namespace-second-open", NtOpenPrivateNamespace(&second, all, &none, mine), SUCCESS);
    inside.RootDirectory = second;
    status("namespace-seen", NtOpenEvent(&opened, 0x00100002, &inside), SUCCESS);
    close_handle(opened);
    status("namespace-other", NtCreatePrivateNamespace(&other, all, &none, others), SUCCESS);
    inside.RootDirectory = other;
    status("namespace-not-seen", NtOpenEvent(&opened, 0x00100002, &inside), (NTSTATUS)0xc0000034u);

    status("namespace-read-only-open", NtOpenPrivateNamespace(&reader, 3, &none, mine), SUCCESS);
    status("namespace-delete-refused", NtDeletePrivateNamespace(reader), ACCESS_DENIED);
    status("namespace-delete", NtDeletePrivateNamespace(first), SUCCESS);
    status("namespace-delete-again", NtDeletePrivateNamespace(second), (NTSTATUS)0xc0000034u);
    status("namespace-deleted-open", NtOpenPrivateNamespace(&refused, all, &none, mine), (NTSTATUS)0xc000003au);
    inside.RootDirectory = second;
    status("namespace-still-seen", NtOpenEvent(&opened, 0x00100002, &inside), SUCCESS);
    close_handle(opened);

    status("namespace-reuse", NtCreatePrivateNamespace(&again, all, &none, mine), SUCCESS);
    inside.RootDirectory = again;
    status("namespace-reuse-empty", NtOpenEvent(&opened, 0x00100002, &inside), (NTSTATUS)0xc0000034u);
    close_handle(again);
    status("namespace-freed", NtOpenPrivateNamespace(&refused, all, &none, mine), (NTSTATUS)0xc000003au);
    if (refused || opened == 0) fail();
    close_handle(event); close_handle(first); close_handle(second); close_handle(reader); close_handle(other);
    RtlDeleteBoundaryDescriptor(mine); RtlDeleteBoundaryDescriptor(others); RtlDeleteBoundaryDescriptor(outside);
    ++completed;
}

static NTSTATUS subkey(HANDLE root, const char *name, HANDLE *key, uint32_t options)
{
    uint16_t units[64]; UNICODE_STRING path = string(name, units);
    OBJECT_ATTRIBUTES oa = attributes(root, &path);
    return NtCreateKey(key, 0xf003f, &oa, 0, 0, options, 0);
}
static NTSTATUS open_subkey(HANDLE root, const char *name, HANDLE *key)
{
    uint16_t units[16]; UNICODE_STRING path = string(name, units);
    OBJECT_ATTRIBUTES oa = attributes(root, &path);
    return NtOpenKey(key, 1, &oa);
}
static NTSTATUS set_number(HANDLE key, uint32_t number)
{
    uint16_t units[16]; UNICODE_STRING name = string("number", units);
    return NtSetValueKey(key, &name, 0, 4, &number, 4);
}
static NTSTATUS number_of(HANDLE key, uint32_t *number)
{
    uint16_t units[16]; UNICODE_STRING name = string("number", units); uint32_t length = 0;
    _Alignas(8) unsigned char value[16];
    NTSTATUS result = NtQueryValueKey(key, &name, 2, value, 16, &length);
    if (result == SUCCESS) *number = u32(value + 12);
    return result;
}
/* The number the key's subkey holds now, or 0. */
static uint32_t stored_number(HANDLE key)
{
    HANDLE leaf = 0; uint32_t number = 0;
    if (open_subkey(key, "Leaf", &leaf) != SUCCESS) return 0;
    (void)number_of(leaf, &number); (void)NtClose(leaf);
    return number;
}

/* The key is left behind restored, so the second boot finds the number 1 in it. */
static void restore_key(const char *path)
{
    HANDLE key = 0, leaf = 0, added = 0, file = 0, writer = 0, other = 0; IO_STATUS_BLOCK iosb;
    uint8_t was = 0; uint32_t number = 0; int64_t start = 0;
    const char *name = "\\SystemRoot\\ntos-restore.hiv", *text = "\\SystemRoot\\ntos-restore.txt";
    status("restore-key", subkey(0, path, &key, 0), SUCCESS);
    number = stored_number(key);
    emit("restore-key", "earlier-boot", number, number);
    eq("restore-key", "kept", number <= 1, 1);

    status("restore-leaf", subkey(key, "Leaf", &leaf, 0), SUCCESS);
    status("restore-leaf-set", set_number(leaf, 1), SUCCESS);
    status("restore-file", open_path(name, &file, 3, 5), SUCCESS);
    status("restore-backup-privilege", RtlAdjustPrivilege(17, 1, 0, &was), SUCCESS);
    status("restore-save", NtSaveKey(key, file), SUCCESS);
    status("restore-drop-privilege", RtlAdjustPrivilege(18, 0, 0, &was), SUCCESS);
    status("restore-unprivileged", NtRestoreKey(key, file, 0), (NTSTATUS)0xc0000061u);
    status("restore-privilege", RtlAdjustPrivilege(18, 1, 0, &was), SUCCESS);

    status("restore-change", set_number(leaf, 2), SUCCESS);
    status("restore-added", subkey(key, "Added", &added, 0), SUCCESS);
    (void)NtClose(added);
    status("restore-volatile", subkey(key, "Volatile", &added, 1), SUCCESS);
    (void)NtClose(added);
    status("restore-open-below", NtRestoreKey(key, file, 0), ACCESS_DENIED);
    eq("restore-open-below", "unchanged", stored_number(key), 2);
    (void)NtClose(leaf);
    status("restore", NtRestoreKey(key, file, 0), SUCCESS);
    eq("restore", "number", stored_number(key), 1);
    status("restore-added-gone", open_subkey(key, "Added", &added), (NTSTATUS)0xc0000034u);
    status("restore-volatile-gone", open_subkey(key, "Volatile", &added), (NTSTATUS)0xc0000034u);

    status("restore-reopen", subkey(key, "Leaf", &leaf, 0), SUCCESS);
    status("restore-change-again", set_number(leaf, 3), SUCCESS);
    status("restore-forced", NtRestoreKey(key, file, 8), SUCCESS);
    eq("restore-forced", "number", stored_number(key), 1);
    NTSTATUS stale = number_of(leaf, &number);
    emit("restore-stale-handle", "status", (uint32_t)stale, (uint32_t)stale);
    eq("restore-stale-handle", "refused", stale != SUCCESS, 1);
    (void)NtClose(leaf);

    status("restore-text", open_path(text, &other, 3, 5), SUCCESS);
    status("restore-text-write", NtWriteFile(other, 0, 0, 0, &iosb, (void *)payload, sizeof(payload), &start, 0), SUCCESS);
    status("restore-not-a-hive", NtRestoreKey(key, other, 0), (NTSTATUS)0xc000015cu);
    status("restore-write-only", open_path(name, &writer, 2, 1), SUCCESS);
    status("restore-unreadable", NtRestoreKey(key, writer, 0), ACCESS_DENIED);
    status("restore-bad-flag", NtRestoreKey(key, file, 0x10), BAD_PARAMETER);
    status("restore-refresh", NtRestoreKey(key, file, 2), (NTSTATUS)0xc00000bbu);
    eq("restore-refused", "unchanged", stored_number(key), 1);
    (void)NtClose(writer); (void)NtClose(file); (void)NtClose(other); (void)NtClose(key);
}
/* A process has as many timer queues, timers and registered waits as it wants. One thread can wait
   for 63 objects besides its own event, so the waits need two. */
enum { QUEUES = 6, CALLBACKS = 100, ONLY_ONCE = 8 };
static struct { HANDLE done; unsigned calls, wanted, timed_out; unsigned char of[CALLBACKS]; } called;
static void count_call(void *context, uint8_t timed_out)
{
    __atomic_add_fetch(&called.of[(uintptr_t)context], 1, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&called.timed_out, timed_out, __ATOMIC_SEQ_CST);
    if (__atomic_add_fetch(&called.calls, 1, __ATOMIC_SEQ_CST) == called.wanted) (void)NtSetEvent(called.done, 0);
}
static void expect_calls(unsigned wanted)
{
    fill((unsigned char *)called.of, sizeof(called.of), 0);
    called.calls = called.timed_out = 0; called.wanted = wanted;
}
static void calls_made(const char *name, unsigned contexts, unsigned each)
{
    int64_t timeout = -600000000ll; unsigned exact = 0;
    status(name, NtWaitForSingleObject(called.done, 0, &timeout), SUCCESS);
    for (unsigned i = 0; i < contexts; ++i) exact += called.of[i] == each;
    eq(name, "exact", exact, contexts);
}
static void timer_wait_case(void)
{
    HANDLE queues[QUEUES], timer, objects[CALLBACKS], waits[CALLBACKS];
    unsigned made = 0, ended = 0;
    status("timer-done-event", NtCreateEvent(&called.done, 0x001f0003, 0, 1, 0), SUCCESS);
    for (int i = 0; i < QUEUES; ++i) made += RtlCreateTimerQueue(&queues[i]) == SUCCESS;
    eq("timer-queues", "made", made, QUEUES);
    expect_calls(CALLBACKS); made = 0;
    for (uintptr_t i = 0; i < CALLBACKS; ++i) {
        made += RtlCreateTimer(queues[i < 40 ? 0 : i % QUEUES], &timer, count_call, (void *)i, 1 + i % 7, 0, 0) == SUCCESS;
    }
    eq("timers", "made", made, CALLBACKS);
    calls_made("timers", CALLBACKS, 1);
    for (int i = 1; i < QUEUES; ++i) ended += RtlDeleteTimerQueueEx(queues[i], (HANDLE)-1) == SUCCESS;
    eq("timer-queues", "deleted", ended, QUEUES - 1);

    expect_calls(5);
    status("timer-period", RtlCreateTimer(queues[0], &timer, count_call, 0, 0, 1, 0), SUCCESS);
    int64_t timeout = -600000000ll;
    status("timer-period-wait", NtWaitForSingleObject(called.done, 0, &timeout), SUCCESS);
    status("timer-period-delete", RtlDeleteTimerQueueEx(queues[0], (HANDLE)-1), SUCCESS);
    unsigned calls = __atomic_load_n(&called.calls, __ATOMIC_SEQ_CST);
    timeout = -200000;
    status("timer-period-after", NtWaitForSingleObject(CURRENT_PROCESS, 0, &timeout), (NTSTATUS)0x102);
    eq("timer-period-after", "calls", __atomic_load_n(&called.calls, __ATOMIC_SEQ_CST) - calls, 0);
    status("timer-queue-again", RtlDeleteTimerQueueEx(queues[0], 0), (NTSTATUS)0xc0000008u);

    expect_calls(CALLBACKS); made = 0;
    for (uintptr_t i = 0; i < CALLBACKS; ++i) {
        made += NtCreateEvent(&objects[i], 0x001f0003, 0, 1, 0) == SUCCESS
            && RtlRegisterWait(&waits[i], objects[i], count_call, (void *)i, UINT32_MAX, 0) == SUCCESS;
    }
    eq("waits", "made", made, CALLBACKS);
    for (int i = CALLBACKS; i--;) (void)NtSetEvent(objects[i], 0);
    calls_made("waits", CALLBACKS, 1);
    expect_calls(CALLBACKS);
    for (int i = 0; i < CALLBACKS; ++i) (void)NtSetEvent(objects[i], 0);
    calls_made("waits-again", CALLBACKS, 1);
    eq("waits-again", "timed-out", called.timed_out, 0);
    ended = 0;
    for (int i = 0; i < CALLBACKS; ++i) ended += RtlDeregisterWaitEx(waits[i], (HANDLE)-1) == SUCCESS;
    eq("waits-again", "ended", ended, CALLBACKS);
    status("wait-ended", RtlDeregisterWaitEx(waits[99], 0), (NTSTATUS)0xc0000008u);

    expect_calls(1);
    status("wait-timeout", RtlRegisterWait(&waits[0], objects[0], count_call, 0, 10, ONLY_ONCE), SUCCESS);
    calls_made("wait-timeout-call", 1, 1);
    eq("wait-timeout-call", "timed-out", called.timed_out, 1);
    status("wait-timeout-end", RtlDeregisterWaitEx(waits[0], (HANDLE)-1), SUCCESS);
    for (int i = 0; i < CALLBACKS; ++i) (void)NtClose(objects[i]);
    (void)NtClose(called.done);
    ++completed;
}

static void restore_key_case(void)
{
    restore_key("\\Registry\\Machine\\System\\ntos-restore");
    restore_key("\\Registry\\Machine\\Software\\ntos-restore");
    ++completed;
}

void NtProcessStartup(void *peb)
{
    (void)peb;
    emit("BEGIN", "version", 1, 1);
    PROCESS_BASIC_INFORMATION process = {0}; uint32_t process_bytes = 0;
    status("identity", NtQueryInformationProcess(CURRENT_PROCESS, 0, &process,
           sizeof(process), &process_bytes), SUCCESS);
    eq("identity", "bytes", process_bytes, sizeof(process));
    if (process.UniqueProcessId == 0) fail();
    emit("identity", "pid", process.UniqueProcessId, process.UniqueProcessId);
    uint16_t parent_units[128], child_units[128];
    UNICODE_STRING parent_name = string("\\SystemRoot\\Fonts", parent_units);
    UNICODE_STRING child_name = string("ntos-file-acceptance.tmp", child_units);
    OBJECT_ATTRIBUTES parent_attrs = attributes(0, &parent_name);
    IO_STATUS_BLOCK iosb = untouched(); HANDLE parent = 0;
    status("parent-open", NtOpenFile(&parent, 0x81 | SYNC, &parent_attrs, &iosb, 7,
           DIRECTORY | SYNC_NONALERT), SUCCESS);
    {
        uint16_t missing_units[128];
        UNICODE_STRING missing_name = string("ntos-file-acceptance-absent.tmp", missing_units);
        OBJECT_ATTRIBUTES missing_attrs = attributes(parent, &missing_name);
        HANDLE missing = (HANDLE)SENTINEL;
        IO_STATUS_BLOCK missing_iosb = untouched();
        status("open-missing-child", NtOpenFile(&missing, 0x81 | SYNC, &missing_attrs,
               &missing_iosb, 7, NON_DIRECTORY | SYNC_NONALERT), (NTSTATUS)0xc0000034u);
        eq("open-missing-child", "handle-unchanged", (uintptr_t)missing, SENTINEL);
        eq("open-missing-child", "iosb-status", missing_iosb.Status, SENTINEL);
        eq("open-missing-child", "iosb-information", missing_iosb.Information, SENTINEL);
    }
    OBJECT_ATTRIBUTES child_attrs = attributes(parent, &child_name); HANDLE child = 0;
    status("relative-create", NtCreateFile(&child, 0x00110183, &child_attrs, &iosb,
           0, 0, 7, 2, NON_DIRECTORY | SYNC_NONALERT | DELETE_ON_CLOSE, 0, 0), SUCCESS);
    eq("relative-create", "information", iosb.Information, 2); ++completed;
    {
        uint16_t absolute_units[128];
        UNICODE_STRING absolute_name = string("\\SystemRoot\\Fonts\\ntos-file-acceptance.tmp", absolute_units);
        OBJECT_ATTRIBUTES absolute_attrs = attributes(0, &absolute_name);
        HANDLE direct = (HANDLE)SENTINEL;
        IO_STATUS_BLOCK direct_iosb = untouched();
        status("direct-create-open", NtCreateFile(&direct, 0x81 | SYNC, &absolute_attrs,
               &direct_iosb, 0, 0, 7, 1, NON_DIRECTORY | SYNC_NONALERT, 0, 0), SUCCESS);
        if (direct == 0 || (uintptr_t)direct == SENTINEL) fail();
        emit("direct-create-open", "handle-published", 1, 1);
        eq("direct-create-open", "iosb-status", (uint32_t)direct_iosb.Status, SUCCESS);
        eq("direct-create-open", "information", direct_iosb.Information, 1);
        eq("direct-create-open", "iosb-padding", u32((unsigned char *)&direct_iosb + 4), 0xababababu);
        status("direct-create-close", NtClose(direct), SUCCESS);
        direct = (HANDLE)SENTINEL;
        direct_iosb = untouched();
        status("direct-create-collision", NtCreateFile(&direct, 0x81 | SYNC, &absolute_attrs,
               &direct_iosb, 0, 0, 7, 2, NON_DIRECTORY | SYNC_NONALERT, 0, 0), (NTSTATUS)0xc0000035u);
        eq("direct-create-collision", "handle-unchanged", (uintptr_t)direct, SENTINEL);
        eq("direct-create-collision", "iosb-status", direct_iosb.Status, SENTINEL);
        eq("direct-create-collision", "iosb-information", direct_iosb.Information, SENTINEL);
    }
    int64_t offset = 0;
    status("write", NtWriteFile(child, 0, 0, 0, &iosb, (void *)payload, sizeof(payload), &offset, 0), SUCCESS);
    eq("write", "information", iosb.Information, sizeof(payload));
    HANDLE reopened = 0;
    status("relative-reopen", NtOpenFile(&reopened, 0x81 | SYNC, &child_attrs, &iosb, 7,
           NON_DIRECTORY | SYNC_NONALERT), SUCCESS);
    unsigned char readback[16];
    status("relative-read", NtReadFile(reopened, 0, 0, 0, &iosb, readback, 16, &offset, 0), SUCCESS);
    eq("relative-read", "bytes", same(readback, payload, sizeof(payload)), 1);
    ++completed;

    /* A valid read-only File handle cannot grant write access. */
    status("write-readonly-handle", NtWriteFile(reopened, 0, 0, 0, &iosb,
           (void *)payload, sizeof(payload), &offset, 0), ACCESS_DENIED);
    status("write-access-before-probe", NtWriteFile(reopened, 0, 0, 0, 0,
           0, sizeof(payload), (int64_t *)1, (uint32_t *)1), ACCESS_DENIED); ++completed;
    OBJECT_ATTRIBUTES wrong_root = attributes(child, &child_name); HANDLE denied = 0;
    status("nondirectory-root", NtOpenFile(&denied, 0x81 | SYNC, &wrong_root, &iosb, 7,
           NON_DIRECTORY | SYNC_NONALERT), NOT_DIRECTORY); ++completed;
    close_handle(parent); close_handle(reopened);
    query_position(child, sizeof(payload)); ++completed;
    query_cases(child); mode_cases(child); fault_cases(child);
    close_handle(child);
    registry_case();
    permanent_event_admission_case();
    named_token_case();
    keyed_cross_object_case();
    named_pipe_cases();
    pipe_security_case();
    pipe_impersonation_case();
    mailslot_case();
    icmp_echo_case();
    directory_watch_case();
    drive_letter_case();
    priority_case();
    shim_cache_case();
    process_suspend_case();
    object_name_case();
    port_name_case();
    refused_request_case();
    direct_device_case();
    section_security_case();
    directory_security_case();
    mapped_file_case();
    mapped_image_case();
    write_watch_case();
    segment_case();
    private_security_case();
    library_case();
    heap_list_case();
    thread_context_case();
    unwind_case();
    directory_ex_case();
    unicode_file_name_case();
    simple_rename_case();
    installed_file_case();
    installed_directory_case();
    process_table_case();
    last_known_good_case();
    process_list_case();
    io_counters_case();
    unicode_normalization_case();
    processor_topology_case();
    processor_time_case();
    handle_list_case();
    machine_record_case();
    io_object_case();
    private_namespace_case();
    restore_key_case();
    x86_image_case();
    x86_process_case();
    x86_run_case();
    x86_debug_case();
    timer_wait_case();
    module_name_case();
    region_count_case();
    image_kind_case();
    module_count_case();
    module_failure_case();
    module_undo_case();
    static_tls_case();
    eq("PASS", "cases", completed, 74);
    emit("EXIT-REQUEST", "status", 0, 0);
    NTSTATUS returned = NtTerminateProcess(CURRENT_PROCESS, SUCCESS);
    emit("FAIL-EXIT-RETURNED", "status", (uint32_t)returned, UINT32_MAX);
    fail();
}
