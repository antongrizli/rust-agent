#if defined(__aarch64__)
.section .text.entry, "ax"
.global _sensor_entry
.type _sensor_entry, %function
_sensor_entry:
    /* Save kernel startup registers (x0=rtld_fini) while keeping original sp intact in x19. */
    mov x19, sp
    stp x0, x1, [sp, #-32]!
    stp x2, x3, [sp, #16]

    /* StaticSensorConfig is placed at _sensor_entry - 0x1000 (page-aligned). */
    adr x0, _sensor_entry
    sub x0, x0, #0x1000
    bl static_sensor_init
    mov x16, x0 /* x16 = orig_entry_abs */

    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp], #32
    mov sp, x19
    br x16

.section .text, "ax"
.global raw_syscall6_untrapped
.hidden raw_syscall6_untrapped
.type raw_syscall6_untrapped, %function
raw_syscall6_untrapped:
    /* args: x0=nr, x1=a0, x2=a1, x3=a2, x4=a3, x5=a4, x6=a5 */
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
    svc #0
    ret

#elif defined(__x86_64__)
.section .text.entry, "ax"
.global _sensor_entry
.type _sensor_entry, %function
_sensor_entry:
    /* Save original rsp and rdx (rtld_fini). Align rsp to 16 bytes for C ABI. */
    mov %rsp, %r12
    push %rdx
    and $-16, %rsp

    lea _sensor_entry(%rip), %rdi
    sub $0x1000, %rdi
    call static_sensor_init
    mov %rax, %r11 /* r11 = orig_entry_abs */

    mov %r12, %rsp
    mov -8(%r12), %rdx
    jmp *%r11

.section .text, "ax"
.global raw_syscall6_untrapped
.hidden raw_syscall6_untrapped
.type raw_syscall6_untrapped, %function
raw_syscall6_untrapped:
    /* SysV args: rdi=nr, rsi=a0, rdx=a1, rcx=a2, r8=a3, r9=a4, [rsp+8]=a5 */
    mov %rdi, %rax
    mov %rsi, %rdi
    mov %rdx, %rsi
    mov %rcx, %rdx
    mov %r8, %r10
    mov %r9, %r8
    mov 8(%rsp), %r9
    syscall
    ret

.global s_sigreturn_tramp
.hidden s_sigreturn_tramp
.type s_sigreturn_tramp, %function
s_sigreturn_tramp:
    mov $15, %rax /* SYS_rt_sigreturn */
    syscall
#endif
