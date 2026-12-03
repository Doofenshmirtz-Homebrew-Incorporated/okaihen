OUTPUT_FORMAT(elf64-littleaarch64)
OUTPUT_ARCH(aarch64)

PHDRS
{
    code   PT_LOAD FLAGS(5); /* R-X */
    rodata PT_LOAD FLAGS(4); /* R-- */
    data   PT_LOAD FLAGS(6); /* RW- */
    dyn    PT_DYNAMIC;
}

SECTIONS
{
    . = 0;

    .text : {
        HIDDEN(__code_start = .);
        KEEP(*(.text.mod0))
        *(.text .text.*)
        *(.plt .plt.*)
        . = ALIGN(0x1000);
    } :code

    . = ALIGN(0x1000);
    .rodata : {
        KEEP(*(.rodata.mod0))
        *(.rodata .rodata.*)
    } :rodata
    .note.gnu.build-id : { *(.note.gnu.build-id) } :rodata
    .hash : { *(.hash) } :rodata
    .dynsym : { *(.dynsym) } :rodata
    .dynstr : { *(.dynstr) } :rodata
    .rela.dyn : { *(.rela.dyn) } :rodata
    .rela.plt : { *(.rela.plt) } :rodata

    . = ALIGN(0x1000);
    .dynamic : {
        *(.dynamic)
    } :data :dyn

    .init_array : {
        PROVIDE_HIDDEN(__init_array_start = .);
        KEEP(*(SORT_BY_INIT_PRIORITY(.init_array.*)))
        KEEP(*(.init_array))
        PROVIDE_HIDDEN(__init_array_end = .);
    } :data

    .data.rel.ro : { *(.data.rel.ro .data.rel.ro.*) } :data
    .got : { *(.got .got.*) } :data
    .got.plt : { *(.got.plt) } :data
    .data : {
        *(.data .data.*)
        . = ALIGN(8);
    } :data

    .bss : {
        HIDDEN(__bss_start = .);
        *(.bss .bss.* COMMON)
        . = ALIGN(0x1000);
        HIDDEN(__bss_end = .);
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.comment)
        *(.ARM.*)
    }
}
