#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Delete the unreachable tail left behind by the L5 reorder (everything between
the `return VictimRound::Rooted;` and the normal W2 entry)."""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = io.open(P, encoding='utf-8').read()

RET = '            return VictimRound::Rooted;\n'
i = s.index(RET) + len(RET)
j = s.index('            support::run_state::enter("w2a");')

dead = s[i:j]
print('removing', len(dead), 'chars of dead code')
assert 'verify_w2_stage' in dead and 'l5_oracle' in dead

s = s[:i] + s[j:]
io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('cleaned')
