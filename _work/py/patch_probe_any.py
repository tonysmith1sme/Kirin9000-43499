#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Generalise GLK_TASK_PROBE: a hex value is used as the leaf-zero target
(e.g. panic_on_oops), the literal "comm" or an empty value keeps the original
task_struct->comm behaviour with the 'M' readback."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

OLD = """            const uintptr_t comm_target =
                    child_task + ghostlock::profile::task_comm_off();"""

NEW = """            /* GLK_TASK_PROBE=<hex> leaf-zeroes that address instead of comm;
             * aimed at panic_on_oops this is what turns every later
             * "stamp missed, chain ran" panic into a survivable oops -- the
             * precondition for measuring anything. */
            const char *probe_spec = std::getenv("GLK_TASK_PROBE");
            const bool probe_comm =
                    probe_spec == nullptr || probe_spec[0] == '\\0' ||
                    (probe_spec[0] == 'c' && probe_spec[1] == 'o');
            const uintptr_t comm_target =
                    probe_comm
                        ? child_task + ghostlock::profile::task_comm_off()
                        : static_cast<uintptr_t>(std::strtoull(probe_spec, nullptr, 16));"""

assert OLD in s, 'anchor not found'
s = s.replace(OLD, NEW, 1)

# the M readback only makes sense for the comm variant
OLD2 = """            if (write(pipes.cmd_write.get(), "M", 1) == 1) {"""
NEW2 = """            if (!probe_comm) {
                pr_success("PROBE: leaf-zero planted at 0x%016zx (no comm readback)\\n",
                           comm_target);
            } else if (write(pipes.cmd_write.get(), "M", 1) == 1) {"""

assert OLD2 in s
s = s.replace(OLD2, NEW2, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('probe generalised')
