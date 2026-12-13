.text
.macro IMPORT_ANCHOR name
.globl \name
\name:
    ud2
    ret
.endm
