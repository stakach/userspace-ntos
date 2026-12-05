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
IMPORT_ANCHOR NtCreateKey
IMPORT_ANCHOR NtSetValueKey
IMPORT_ANCHOR NtQueryValueKey
IMPORT_ANCHOR NtClose
IMPORT_ANCHOR NtDelayExecution
IMPORT_ANCHOR GetLastError
IMPORT_ANCHOR SetLastError
IMPORT_ANCHOR GetGUIThreadInfo
IMPORT_ANCHOR GetShellWindow
IMPORT_ANCHOR WindowFromPoint
IMPORT_ANCHOR GetWindowThreadProcessId
IMPORT_ANCHOR GetClassNameW
IMPORT_ANCHOR GetWindowRect
IMPORT_ANCHOR SendMessageTimeoutW
