/* flat blob layout for the binder stub: code, read-only data, params.
   base 0 so nm addresses equal blob offsets. */
SECTIONS
{
  . = 0;
  .text   : { *(.text .text.*) }
  .rodata : { *(.rodata .rodata.*) }
  .params : { *(.params) }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.eh_frame_hdr) *(.gnu*) }
}
ENTRY(stub_entry)
