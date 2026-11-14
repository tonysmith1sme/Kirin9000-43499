#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Add `--msf-chunks N` so phase 2 can be switched off: with 0 chunks the only
slab that can still be discarded is the victim's, which turns the posix slab
count into a per-slab oracle for phase 3."""
import io

P = r'E:\Kirin9000-43499\work\timer-98260\src\timer98260.c'
s = io.open(P, encoding='utf-8').read()

OLD = '''else if (!strcmp(argv[i], "--msf-stages") && i + 1 < argc)
            cfg.msf_stages = atoi(argv[++i]);'''

NEW = '''else if (!strcmp(argv[i], "--msf-stages") && i + 1 < argc)
            cfg.msf_stages = atoi(argv[++i]);
        /* --msf-chunks 0 disables phase 2, so the only slab that can still be
         * discarded is the victim's: the posix slab count then answers "did
         * phase 3 empty and discard the victim slab" directly. */
        else if (!strcmp(argv[i], "--msf-chunks") && i + 1 < argc)
            cfg.msf_chunks = atoi(argv[++i]);'''

assert OLD in s, 'parser anchor not found'
s = s.replace(OLD, NEW, 1)
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('--msf-chunks added')
