#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Add --drain-wait MS: sleep between phase 2 (queue 14 chunk freezes) and
phase 3 (empty the victim slab), so unfreeze_partials() runs *before* the free
that drops the victim slab to inuse==0 -- the only ordering in which that free
takes SLUB's discard branch."""
import io

P = r'E:\Kirin9000-43499\work\timer-98260\src\timer98260.c'
s = io.open(P, encoding='utf-8').read()

# 1) struct field
OLD1 = '    int msf_chunks;    /* spaced 58-object chunks to empty isolated slabs */'
NEW1 = ('    int msf_chunks;    /* spaced 58-object chunks to empty isolated slabs */\n'
        '    int drain_wait_ms; /* sleep between phase 2 and phase 3 so the\n'
        '                        * cpu_partial drain precedes the victim\'s last free */')
assert OLD1 in s
s = s.replace(OLD1, NEW1, 1)

# 2) default
OLD2 = '    cfg.msf_chunks = 14;'
NEW2 = '    cfg.msf_chunks = 14;\n    cfg.drain_wait_ms = 0;'
assert OLD2 in s
s = s.replace(OLD2, NEW2, 1)

# 3) the wait itself, between phase 2 and phase 3
OLD3 = '''        for (int i = pn - 29; i < pn; i++)              /* phase 3 */'''
NEW3 = '''        if (cfg->drain_wait_ms > 0) {
            /* Let the 14 chunk freezes be processed first: unfreeze_partials()
             * runs once more than cpu_partial (13) slabs are queued, and only a
             * slab that is already off the frozen list can be discarded by the
             * free that brings it to inuse==0. */
            usleep((useconds_t)cfg->drain_wait_ms * 1000);
        }
        for (int i = pn - 29; i < pn; i++)              /* phase 3 */'''
assert OLD3 in s
s = s.replace(OLD3, NEW3, 1)

# 4) CLI
OLD4 = '''        else if (!strcmp(argv[i], "--msf-chunks") && i + 1 < argc)
            cfg.msf_chunks = atoi(argv[++i]);'''
NEW4 = OLD4 + '''
        else if (!strcmp(argv[i], "--drain-wait") && i + 1 < argc)
            cfg.drain_wait_ms = atoi(argv[++i]);'''
assert OLD4 in s
s = s.replace(OLD4, NEW4, 1)

io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('--drain-wait added')
