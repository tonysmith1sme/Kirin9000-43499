import io

# ---- target.h: feature switches
p = r'E:\Kirin9000-43499\work\nop-an00-exploit\src\targets\nop-an00-HOS3.0\target.h'
s = open(p, encoding='utf-8').read()
add = """
/* HarmonyOS 3.0 has no APEX (/apex is absent) and its wallpaper stack is not
 * the AOSP one, so only the /data/local/tmp su client is installed. */
#define SU_APEX_INSTALL 0
#define WALLPAPER_INSTALL 0
"""
if 'SU_APEX_INSTALL' not in s:
    s = s.replace('#endif\n', add + '\n#endif\n')
open(p, 'w', encoding='utf-8', newline='\n').write(s)

# ---- preload.c guards
p = r'E:\Kirin9000-43499\work\nop-an00-exploit\src\preload.c'
s = open(p, encoding='utf-8').read()

old = """static void install_extra_su_clients(void) {
  install_local_su_client();
  install_adb_visible_su();
}"""
new = """static void install_extra_su_clients(void) {
  install_local_su_client();
#if SU_APEX_INSTALL
  install_adb_visible_su();
#endif
}"""
assert old in s
s = s.replace(old, new)

old = """static int write_embedded_su(void) {
  if (!ensure_su_mount()) {
    return 0;
  }
  return write_embedded_su_file(SU_DST_DIR, SU_DST);
}"""
new = """static int write_embedded_su(void) {
#if SU_APEX_INSTALL
  if (!ensure_su_mount()) {
    return 0;
  }
  return write_embedded_su_file(SU_DST_DIR, SU_DST);
#else
  /* no APEX on HarmonyOS: the su client lives in /data/local/tmp only */
  return 1;
#endif
}"""
assert old in s
s = s.replace(old, new)

old = """    execl(SU_DST, "su", "--daemon", (char *)NULL);"""
new = """#if SU_APEX_INSTALL
    execl(SU_DST, "su", "--daemon", (char *)NULL);
#else
    execl(SU_LOCAL, "su", "--daemon", (char *)NULL);
#endif"""
assert old in s
s = s.replace(old, new)

old = """int install_embedded_wallpaper(void) {"""
new = """#if !WALLPAPER_INSTALL
int install_embedded_wallpaper(void) {
  errno = ENOSYS;
  return 0;
}
#else
int install_embedded_wallpaper(void) {"""
assert old in s
s = s.replace(old, new)

# close the #else block: append #endif before the constructor
old = """__attribute__((constructor)) static void load(void) {"""
new = """#endif /* WALLPAPER_INSTALL */

__attribute__((constructor)) static void load(void) {"""
assert old in s
s = s.replace(old, new)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('preload.c patched')
