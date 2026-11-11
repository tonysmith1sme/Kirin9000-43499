p = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = open(p, encoding='utf-8').read()

old = """                if (!selinux_ok) {
                    pr_warning("Write 1 failed\\n");
                    return StageResult::Failed;
                }"""
new = """                if (!selinux_ok) {
                    /* NOP-AN00 / HarmonyOS 3.0: CONFIG_SECURITY_SELINUX_DEVELOP is
                     * off, get_selinux_enforcing() compiles to `mov w0,#1; ret`,
                     * so there is no writable enforcing variable and W1 can never
                     * verify.  Keep going: the credential SID patch (W2) is what
                     * actually lifts the sandbox on this kernel. */
                    pr_warning("Write 1 failed; no writable selinux_enforcing on "
                               "this kernel, continuing with cred-SID only\\n");
                    support::run_state::complete("w1a");
                    support::run_state::complete("w1b");
                    return StageResult::Continue;
                }"""
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('W1 made non-fatal for kernels without selinux_enforcing')
