#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Add an unbuffered probe right after attack_write() returns, to locate where the
process disappears (the log always stops at "PI route done")."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

OLD = '''                    landed = Cve2026_43499Policy::template attack_write<M>(
                        session, request, stage);'''
NEW = OLD + '''
                    /* unbuffered probe: if this line never appears, the process
                     * died inside attack_write's epilogue. */
                    (void) !write(STDERR_FILENO, "[probe] attack_write returned\\n", 30);'''
assert OLD in s
s = s.replace(OLD, NEW, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('probe added')
