/* Native BootExecute helper: register the isolated GUI observer through real Run metadata. */
#include "fixture.h"

IMPORT NTSTATUS NTAPI NtCreateKey(HANDLE *, ULONG, OBJECT_ATTRIBUTES *, ULONG,
                                  UNICODE_STRING *, ULONG, ULONG *);
IMPORT NTSTATUS NTAPI NtSetValueKey(HANDLE, UNICODE_STRING *, ULONG, ULONG,
                                    const void *, ULONG);
IMPORT NTSTATUS NTAPI NtQueryValueKey(HANDLE, UNICODE_STRING *, ULONG,
                                      void *, ULONG, ULONG *);
IMPORT NTSTATUS NTAPI NtClose(HANDLE);

static void fail(const char *stage, NTSTATUS status, HANDLE key) {
    char line[160], *out = append(line, "[focus-setup] FAIL ");
    out = append(out, stage);
    out = append(out, " status=");
    out = hex_pointer(out, (ULONG)status);
    *out = 0;
    emit(line);
    if (key) (void)NtClose(key);
    terminate(status != 0 ? status : (NTSTATUS)0xc0000001);
}

void NtProcessStartup(void *reserved) {
    (void)reserved;
    ULONG_PTR pid = 0;
    NTSTATUS status = own_pid(&pid);
    if (status != 0) fail("PID", status, 0);

    static WCHAR path[] =
        L"\\Registry\\Machine\\Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    static WCHAR value[] = L"NtosFocusObserver";
    static WCHAR command[] = L"%SystemRoot%\\System32\\focus_observer.exe";
    UNICODE_STRING key_name = {sizeof(path) - sizeof(WCHAR), sizeof(path), path};
    UNICODE_STRING value_name = {sizeof(value) - sizeof(WCHAR), sizeof(value), value};
    OBJECT_ATTRIBUTES attributes = {sizeof(attributes), 0, &key_name, 0x40, 0, 0};
    HANDLE key = 0;
    ULONG disposition = 0;
    status = NtCreateKey(&key, 3, &attributes, 0, 0, 0, &disposition);
    if (status != 0 || !key) fail("CREATE-RUN", status, key);
    status = NtSetValueKey(key, &value_name, 0, 2, command, sizeof(command));
    if (status != 0) fail("SET-RUN", status, key);

    union { ULONG_PTR alignment; unsigned char bytes[512]; } result;
    ULONG required = 0;
    status = NtQueryValueKey(key, &value_name, 2, result.bytes, sizeof(result.bytes), &required);
    if (status != 0 || required != 12 + sizeof(command))
        fail("READBACK-RUN", status, key);
    ULONG *header = (ULONG *)result.bytes;
    if (header[1] != 2 || header[2] != sizeof(command))
        fail("READBACK-TYPE", (NTSTATUS)0xc0000001, key);
    for (ULONG index = 0; index < sizeof(command); ++index) {
        if (result.bytes[12 + index] != ((const unsigned char *)command)[index])
            fail("READBACK-DATA", (NTSTATUS)0xc0000001, key);
    }
    status = NtClose(key);
    if (status != 0) fail("CLOSE-RUN", status, 0);
    char line[160], *out = append(line, "[focus-setup] PASS RUN-REGISTERED pid=");
    out = decimal(out, pid);
    *out = 0;
    emit(line);
    terminate(0);
}
