/* Minimal startup for running XC32 PIC32M code under qemu-mipsel (Linux user mode, o32):
   set $gp, call main, exit_group(main's return value). The stack is the one QEMU provides. */
    .text
    .set noreorder
    .globl __start
    .ent __start
__start:
    la $gp, _gp
    addiu $sp, $sp, -32
    jal main
    nop
    move $a0, $v0
    li $v0, 4246        /* exit_group */
    syscall
    nop
    .end __start

/* void q_write(const char *s, unsigned n): write(1, s, n). */
    .globl q_write
    .ent q_write
q_write:
    move $a2, $a1
    move $a1, $a0
    li $a0, 1
    li $v0, 4004        /* write */
    syscall
    jr $ra
    nop
    .end q_write
