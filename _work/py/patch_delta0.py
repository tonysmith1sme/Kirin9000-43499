p = r'E:\Kirin9000-43499\work\nop-an00-exploit\src\targets\nop-an00-HOS3.0\target.h'
s = open(p, encoding='utf-8').read()

old = """#define P0_KERNEL_PHYS_LOAD 0x00080000ULL
#define P0_KERNEL_PHYS_LOAD_CANDIDATES \\
  { 0x80000ULL, 0x480000ULL, 0x400000ULL, 0x0ULL, 0x100000ULL, 0x200000ULL }"""
new = """/* Measured on the device: the linear-map alias of the image is
 * PAGE_OFFSET | (image_off + 0), i.e. _text sits at PHYS_OFFSET.  Proof:
 * reading the alias of ashmem_fops+FOPS_OPEN_OFF (image off 0x03100060)
 * returned the canonical ashmem_open.cfi_jt pointer, while delta 0x80000 read
 * an unrelated .data pointer (0xffffffe3db768a60).  Keep the alternatives as
 * a fallback list, delta 0 first. */
#define P0_KERNEL_PHYS_LOAD 0x00000000ULL
#define P0_KERNEL_PHYS_LOAD_CANDIDATES \\
  { 0x0ULL, 0x80000ULL, 0x480000ULL, 0x400000ULL, 0x100000ULL, 0x200000ULL }"""
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('P0 delta corrected to 0 (measured)')
