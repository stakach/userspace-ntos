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
IMPORT_ANCHOR NtUserGetAncestor
IMPORT_ANCHOR NtUserGetForegroundWindow
IMPORT_ANCHOR NtUserGetClassName
