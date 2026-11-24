/* blob.ld -- link script for the iAP2 RouteGuidance blob.
 *
 * The blob is appended to libiAP2.so.1.0.0 at file/vaddr 0x68000 and
 * executed in place inside ipodservice, so it is a FLAT image at one
 * fixed base: no PT_LOAD split, no relocations, no dynamic anything.
 * build_blob_arm.py turns the SHF_ALLOC PROGBITS sections into
 * blob_arm.bin by their vaddr minus 0x68000 (the objcopy -O binary
 * rule), and repurposes one PT_NOTE phdr of the host library as a
 * PT_LOAD with p_memsz = the highest ALLOC end, so the NOBITS tail is
 * mapped RW and zero-filled by the kernel at load time.
 *
 * THREE LAYOUT RULES, all of them load-bearing:
 *
 *  1. Everything starts at 0x68000 and nothing is placed below it.
 *     flat_image() drops any section with addr < BLOB_VADDR.
 *
 *  2. .bss MUST come LAST. filesz is derived from the PROGBITS
 *     sections only, so the flat image ends where .bss begins; that is
 *     what makes `memsz - filesz` exactly the zero-filled tail. Put a
 *     PROGBITS section after .bss and the .bss bytes would land in the
 *     middle of the file image, be written to flash as literal zeros,
 *     and rg_state S would no longer start zeroed.
 *
 *  3. rg_state S must live in .bss, not .data. Two reasons: it must
 *     start zeroed on every ipodservice start (the counters are the
 *     whole diagnostic), and it must NOT consume file bytes -- the
 *     round-4 PT_LOAD is sized filesz + bss so S is covered by p_memsz
 *     alone. build_blob_arm.py reads the linked .bss size back and
 *     asserts S + sizeof(.bss) fits inside p_memsz, so growing the
 *     struct is checked, not assumed.
 *
 * rg_maneuver_icon is the opposite case: a const table, so it belongs
 * in .rodata and IS part of the file image (build_blob_arm.py reads it
 * back out of the shipped .so at map_vaddr to verify the icon codes).
 */
OUTPUT_FORMAT("elf32-littlearm")
OUTPUT_ARCH(arm)
ENTRY(rg_dispatch)

SECTIONS
{
    . = 0x68000;

    .text : {
        *(.text .text.*)
    }

    /* Literal pools: the ARM assembler emits them inline in .text, but
     * keep the section name covered in case a future compiler moves
     * them out. They are code-adjacent data, so they must stay in the
     * file image and inside the first PROGBITS block. */
    .rodata : ALIGN(8) {
        *(.rodata .rodata.*)
        *(.text.pool*)
    }

    .data : ALIGN(8) {
        *(.data .data.*)
        *(.got .got.plt .got.*)
    }

    /* Rule 2: last. Anything with initialisers above this line. */
    .bss : ALIGN(8) {
        *(.bss .bss.*)
        *(COMMON)
    }

    /* Non-ALLOC bookkeeping. Harmless either way -- flat_image() skips
     * them because SHF_ALLOC is clear -- but naming them keeps the
     * orphan-section warnings quiet and stops lld from inventing an
     * address for them. */
    .ARM.attributes 0 : { *(.ARM.attributes) }
    .comment        0 : { *(.comment) }
    .note.GNU-stack 0 : { *(.note.GNU-stack) }
    .ARM.exidx      0 : { *(.ARM.exidx*) }
}
