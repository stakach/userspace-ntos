#include "fixture.h"

typedef struct {
    float eM11, eM12, eM21, eM22, eDx, eDy;
} XFORM;
_Static_assert(sizeof(XFORM) == 24, "NT AMD64 XFORM");

/* win32k makes a thread a GUI thread through user32's callback table. */
IMPORT NTSTATUS NTAPI LdrLoadDll(WCHAR *, ULONG *, UNICODE_STRING *, HANDLE *);
IMPORT int NTAPI NtGdiCombineTransform(XFORM *, const XFORM *, const XFORM *);

void WinMainCRTStartup(void) {
    const char *fixture = "[win32k-seh-probe]";
    ULONG_PTR pid = 0;
    NTSTATUS status = begin(fixture, &pid);
    if (status != 0) {
        emit("[win32k-seh-probe] FAIL PID");
        terminate(fixture, status);
    }

    static WCHAR text[] = u"user32.dll";
    UNICODE_STRING name = {sizeof(text) - sizeof(WCHAR), sizeof(text), text};
    HANDLE user32 = 0;
    status = LdrLoadDll(0, 0, &name, &user32);
    if (status != 0) {
        emit("[win32k-seh-probe] FAIL LOAD-USER32");
        terminate(fixture, status);
    }

    const XFORM identity = {1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f};
    emit("[win32k-seh-probe] CALL output=0x8");
    int returned = NtGdiCombineTransform((XFORM *)(ULONG_PTR)0x8, &identity, &identity);

    /* Reaching this call proves the same GUI process resumed after win32k returned.
       The native SEH fault and handled-restore receipts must independently prove why. */
    ULONG_PTR after_pid = 0;
    status = query_pid(fixture, "POST-CALL-PID-QUERY", &after_pid);
    char line[256], *cursor = append(line, fixture);
    cursor = append(cursor, " AFTER-CALL pid=");
    cursor = decimal(cursor, after_pid);
    cursor = append(cursor, " result=");
    cursor = decimal(cursor, (ULONG_PTR)(ULONG)returned);
    *cursor = 0;
    emit(line);
    if (status != 0 || after_pid != pid || returned != 0) {
        emit("[win32k-seh-probe] FAIL HANDLED-RETURN");
        terminate(fixture, (NTSTATUS)0xc0000001);
    }
    emit("[win32k-seh-probe] PASS HANDLED-RETURN");
    terminate(fixture, 0);
}
