#!/usr/bin/env python3
"""Solve the KASLR slide for the *current boot* of NOP-AN00.

Method (no root, no ftrace, no /proc/kallsyms):
  * perf_event_paranoid is -1 on this device, so a kernel-only
    PERF_COUNT_SW_CPU_CLOCK event with PERF_SAMPLE_IP hands out unmasked
    regs->pc values (registers are not PAC-signed, unlike stack return
    addresses from PERF_SAMPLE_CALLCHAIN).
  * Every sampled PC lies in .text, so slide is confined to
    [max(pc) - _etext, min(pc) - _stext].
  * Within that window, the slide that makes *every* sampled PC land inside a
    known symbol (<= 0x2000 past its start) is unique.
"""
import bisect
import json
import subprocess
import sys

KALLSYMS = r'E:\Kirin9000-43499\_work\out\kallsyms.json'
TEXT = 0xffffffc010000000
DEV = '/data/local/tmp/perfips'


def load_syms():
    d = json.load(open(KALLSYMS))
    items = sorted((a, n) for n, adds in d['syms'].items() for a in adds)
    addrs = [a for a, _ in items]
    names = [n for _, n in items]
    return addrs, names, d['syms']


def collect(rounds=40000):
    out = subprocess.run(['adb', 'shell', f'{DEV} {rounds}'],
                         capture_output=True, text=True).stdout
    ips = []
    for line in out.splitlines():
        if line.startswith('IP '):
            ips.append(int(line.split()[1], 16))
    return ips


def solve(ips, addrs, names, syms):
    stext = syms['_stext'][0]
    etext = syms['_etext'][0]
    lo = max(ips) - etext
    hi = min(ips) - stext
    if hi < lo:
        raise SystemExit('inconsistent corpus (module addresses?)')

    def near(addr):
        i = bisect.bisect_right(addrs, addr) - 1
        return i >= 0 and (addr - addrs[i]) <= 0x2000

    best = []
    for step in (0x10000, 0x1000, 0x100):
        cand = [s for s in range((lo + step - 1) // step * step, hi + 1, step)]
        scored = []
        for s in cand:
            out = sum(0 for _ in ())
            ok = all(near(ip - s) for ip in ips)
            out = sum(1 for ip in ips if not near(ip - s))
            scored.append((out, s))
        scored.sort()
        if scored and scored[0][0] == 0:
            best = [s for o, s in scored if o == 0]
            break
        best = [s for o, s in scored[:3]]
    return best


def main():
    addrs, names, syms = load_syms()
    ips = collect()
    if len(ips) < 32:
        raise SystemExit('too few samples: %d' % len(ips))
    uniq = sorted(set(ips))
    print('samples=%d unique=%d min=%#x max=%#x' % (len(ips), len(uniq),
                                                    min(uniq), max(uniq)))
    cands = solve(ips, addrs, names, syms)
    for s in cands:
        print('slide=%#x  text=%#x' % (s, TEXT + s))
    if len(cands) == 1:
        # show what the hottest samples resolve to, as a sanity signal
        import collections
        c = collections.Counter(ips)
        for ip, n in c.most_common(6):
            a = ip - cands[0]
            i = bisect.bisect_right(addrs, a) - 1
            print('  %016x x%-4d %s+%#x' % (ip, n, names[i], a - addrs[i]))


if __name__ == '__main__':
    main()
