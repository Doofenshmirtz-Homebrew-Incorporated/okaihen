/* SPDX-License-Identifier: ISC
 * Copyright 2026 kaiHEN contributors
 *
 * Minimal NRO0 + MOD0 startup for kaiHEN .nro plugins hosted by plugin-host.nso.
 * Entered directly at image base + 0x0 with:
 *   x0 = const KaihenHostApi* host
 *   x1 = KaihenPluginDesc* out
 * Returns Result in x0.
 */
.section .crt0, "ax"
.global _start
.type _start, %function
_start:
    b       _kaihen_nro_start
    .word   __kaihen_nro_mod0 - _start
    .ascii  "KAIHENN0"
    /* Space for the 0x70-byte NRO0 header filled in by elf2nro (0x10..0x7F). */
    .space  0x70

_kaihen_nro_start:
    stp     x29, x30, [sp, #-32]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]

    mov     x19, x0
    mov     x20, x1

    /* Zero .bss (__bss_start__..__bss_end__) using PC-relative addressing. */
    adrp    x9, __bss_start__
    add     x9, x9, :lo12:__bss_start__
    adrp    x10, __bss_end__
    add     x10, x10, :lo12:__bss_end__
1:
    cmp     x9, x10
    b.hs    2f
    str     xzr, [x9], #8
    b       1b
2:
    /* Apply self-relocations (DT_RELA / DT_RELR) relative to image base. */
    adr     x0, _start
    adrp    x1, _DYNAMIC
    add     x1, x1, :lo12:_DYNAMIC
    bl      _kaihen_nro_relocate

    /* Run C++ global constructors and invoke kaihen_plugin_init(host, out). */
    mov     x0, x19
    mov     x1, x20
    bl      _kaihen_nro_entry

    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #32
    ret
.size _start, . - _start

.align 2
.global __kaihen_nro_mod0
__kaihen_nro_mod0:
    .ascii  "MOD0"
    .word   _DYNAMIC - __kaihen_nro_mod0
    .word   __bss_start__ - __kaihen_nro_mod0
    .word   __bss_end__ - __kaihen_nro_mod0
    .word   __eh_frame_hdr_start - __kaihen_nro_mod0
    .word   __eh_frame_hdr_end - __kaihen_nro_mod0
    .word   0
