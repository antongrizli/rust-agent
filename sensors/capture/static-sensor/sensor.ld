ENTRY(_sensor_entry)
SECTIONS {
    . = 0x0;
    .text : {
        *(.text.entry)
        *(.text*)
    }
    .rodata : ALIGN(8) {
        *(.rodata*)
    }
    .data : ALIGN(8) {
        *(.data*)
    }
    .bss : ALIGN(16) {
        *(.bss*)
        *(COMMON)
    }
    /DISCARD/ : {
        *(.comment)
        *(.eh_frame*)
        *(.note*)
    }
}
