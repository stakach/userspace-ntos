.text
.macro IMPORT_ANCHOR name
.globl \name
\name:
    ud2
    ret
.endm
IMPORT_ANCHOR NtDisplayString
IMPORT_ANCHOR NtQueryInformationProcess
IMPORT_ANCHOR NtTerminateProcess
IMPORT_ANCHOR LdrLoadDll
IMPORT_ANCHOR NtDelayExecution
IMPORT_ANCHOR NtQuerySystemTime
IMPORT_ANCHOR NtTerminateThread
IMPORT_ANCHOR RtlCreateUserThread
IMPORT_ANCHOR NtUserLoadKeyboardLayoutEx
IMPORT_ANCHOR NtUserGetAncestor
IMPORT_ANCHOR NtUserGetForegroundWindow
IMPORT_ANCHOR NtUserGetClassName
