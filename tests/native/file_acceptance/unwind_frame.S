# int unwind_frame(void (*leave)(void *frame, void *landing, void *stack))
# A function with a frame pointer that has allocated stack dynamically. `leave` ends in an unwind
# to `landing`, which stores what it finds in `unwind_landed`: RAX, R12 and how far the stack
# pointer is from where it was. Returns 0 if `leave` returned instead.
.text
.globl unwind_frame, unwind_frame_end
.def unwind_frame; .scl 2; .type 32; .endef
.seh_proc unwind_frame
unwind_frame:
    pushq %rbp
    .seh_pushreg %rbp
    pushq %rbx
    .seh_pushreg %rbx
    pushq %r12
    .seh_pushreg %r12
    subq $0x20, %rsp
    .seh_stackalloc 0x20
    movq %rsp, %rbp
    .seh_setframe %rbp, 0
    .seh_endprologue
    movq %rcx, %rax
    subq $0x40, %rsp
    movq %rsp, %rbx
    movl $0x1234, %r12d
    movq %rbp, %rcx
    leaq landing(%rip), %rdx
    movq %rsp, %r8
    callq *%rax
    xorl %eax, %eax
    jmp done
landing:
    leaq unwind_landed(%rip), %rcx
    movq %rax, (%rcx)
    movq %r12, 8(%rcx)
    subq %rsp, %rbx
    movq %rbx, 16(%rcx)
    movl $1, %eax
done:
    leaq 0x20(%rbp), %rsp
    popq %r12
    popq %rbx
    popq %rbp
    retq
unwind_frame_end:
    .seh_endproc
