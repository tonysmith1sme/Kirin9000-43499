$ErrorActionPreference = "Stop"
Set-Location "E:\Kirin9000-43499"

# housekeeping first: undo accidental noise (BOM, scratch reuse, rebuilt binary)
git checkout -- _work/py/build_ghostlock_native.py _work/dev/t64560stk
Copy-Item _work/dev/bisect.sh _work/dev/bisect_98260.sh -Force
git checkout -- _work/dev/bisect.sh

# ---------------------------------------------------------------- commit 1
git add work/timer-98260/src/timer98260.c work/HANDOFF-98260.md
git add work/timer-98260/src/churn.c work/timer-98260/src/tailtest.c `
        work/timer-98260/src/m256probe.c work/timer-98260/src/ptmxland.c `
        work/timer-98260/src/xaorder.c work/timer-98260/src/sleeptest.c
git commit -m "98260: anon-page reclaim attempts, drain pool and probe tools" -m "The discarded posix slab page never comes back to any allocation we tried, so
this round attacked the buddy layer from both sides and closed the question:

* --pre-pressure maps and touches anonymous pages before the discard, so the
  post-discard faults have to descend into free_area[1][MOVABLE] (list_add is
  LIFO, so the head is our freshly freed block).  Measured: 90,000 payload
  pages / 360 MB still miss, so the block is not on the MOVABLE list either.
* --drain keeps a pool of posix slabs allocated before the prefill.
* --groom 3 does the fdtable expansion in a child that exits, so the order-4/5/6
  arrays are released back onto the UNMOVABLE lists instead of being pinned -
  the earlier in-process variant could never feed the posix cache.
* probes: churn (background slab churn = 0), tailtest (SLUB discard rules),
  m256probe / ptmxland / xaorder (medium geometry), sleeptest (usleep sanity).

Verdict: the block lands on a migratetype no userspace-reachable allocation
reads (RECLAIMABLE or CMA), so 98260 is environmentally blocked on this device." | Out-String

# ---------------------------------------------------------------- commit 2
git add work/cve-2026-43499-revisit.md work/cve-value-assessment-nop-an00-v2.md `
        work/cve-value-assessment-nop-an00.md
git commit -m "docs: 43499 re-examination, device results and value re-ranking" -m "cve-2026-43499-revisit.md walks the sink algebra from the vendor source and
records every on-device result:

* the panic is not Huawei's CONFIG_HW_FUTEX_PI code (it only reads scalar
  waiter fields); it is rt_mutex_dequeue() being followed unconditionally by
  rt_mutex_enqueue(), which walks the tree the erase just changed;
* GLK_TWO_PASS: with the tuned shift the fd_set window only reaches
  waiter+0x20..0x40, so tree_entry was never stamped and rt_mutex_dequeue()
  returned on RB_EMPTY_NODE() - no write at all.  Two passes (shift 8 + 4) fix
  it; a poisoned R then faults, which is the first deterministic proof that the
  erase really runs on the forged node;
* the write target must satisfy [T-8]==0, [T+8]==0 and [T+0x10]==0 at runtime
  because the write address is always lock+8 and the chain trylocks the lock,
  reads its top waiter and reads its owner;
* the route file's earlier changes broke the trigger itself (a no-stamp run
  panicked on every attempt); that is fixed and the value table updated." | Out-String

# ---------------------------------------------------------------- commit 3
git add _work/py/find_fops_slot.py _work/py/find_triggerable.py `
        _work/py/find_observable.py _work/py/find_win.py _work/py/find_useful.py `
        _work/py/classify_anchors.py _work/py/peek_img.py _work/py/pick_slot.py `
        _work/py/near_syms.py _work/py/lines.py
git commit -m "tools: image scans for writable anchors and readable oracles" -m "Static helpers used by the 43499 section: locate .data slots whose lock
neighbourhood is all-zero, classify the 109 ops-pointer anchors by trigger
surface, and enumerate readable sysctls to see whether any of them could serve
as a write oracle (none can: every readable variable has non-zero neighbours)." | Out-String

# ---------------------------------------------------------------- commit 4
git add _work/dev/.gitignore
git add _work/py/push_verify.py _work/py/run_verified.py _work/py/run_clean2.py `
        _work/py/run_clean3.py _work/py/run_cred.py _work/py/run_poison.py `
        _work/py/run_poison2.py _work/py/run_one.py _work/py/run_pipe.py `
        _work/py/run_pairs.py _work/py/run_groups.py _work/py/run_diff.py `
        _work/py/run_twopass.py _work/py/run_twopass2.py _work/py/run_twopass3.py `
        _work/py/run_twopass4.py _work/py/run_sweep.py _work/py/run_sweep2.py `
        _work/py/run_sweep3.py _work/py/run_one7.py _work/py/check_one.py `
        _work/py/sweep_result.py _work/py/sweep_compare.py _work/py/stats.py `
        _work/py/stats_zv.py _work/py/stats2.py _work/py/baseline.py `
        _work/py/old_stats.py _work/py/cleanup.py _work/py/cleanboot.py `
        _work/py/nostamp_repeat.py _work/py/verify_seq.py
git add _work/dev/anchors.md _work/dev/backup_select_stack_route.cpp
git add _work/dev/bisect_98260.sh _work/dev/drain2.sh _work/dev/drainrun.sh `
        _work/dev/ppressure.sh _work/dev/glclean.sh _work/dev/gldry.sh `
        _work/dev/glrun.sh _work/dev/glrun2.sh _work/dev/glrun3.sh `
        _work/dev/glrun4.sh _work/dev/glrun5.sh _work/dev/gnostamp.sh `
        _work/dev/hangchk.sh _work/dev/wchan.sh _work/dev/syscallchk.sh `
        _work/dev/oldbin.sh _work/dev/commit_gl.ps1
git commit -m "tools: hash-verified device runs, candidate sweep and statistics" -m "Measurement infrastructure, all of it born from concrete traps:

* push_verify.py / run_*.py push the binary, compare sha256 and run in the same
  adb session - a push that raced a panic leaves a same-size, different-content
  file, which silently turned a no-op into an 'experiment result';
* stats*.py / baseline.py / verify_seq.py run arms with a clean adb reboot after
  every death: consecutive panics leave the handset degraded (the untouched
  2026-10-31 binary panics there too) and a cold reboot restores it;
* cleanboot.py / cleanup.py / old_stats.py drive that protocol and keep the
  2026-10-31 binary as the environment control;
* backup_select_stack_route.cpp is the pre-reset route implementation that broke
  the trigger; anchors.md is the classified anchor list." | Out-String

# ---------------------------------------------------------------- commit 5
git add _work/py/patch_pressure.py _work/py/patch_groom3.py `
        _work/py/patch_handoff67.py _work/py/patch_value15.py _work/py/patch_row1.py `
        _work/py/patch_revisit12.py _work/py/patch_revisit125.py `
        _work/py/patch_revisit13.py _work/py/patch_revisit137.py `
        _work/py/patch_revisit139.py _work/py/patch_revisit1311.py `
        _work/py/patch_revisit1313.py
git commit -m "tools: document patchers for the handoff and value docs" -m "The notes are large enough that they are edited by script; these keep the exact
insertions reproducible (anon-pressure section, the sink constraint tables, the
per-round device results and the value re-ranking)." | Out-String

git add _work/py/patch_clean2.py _work/py/patch_clean3.py `
        _work/py/patch_clean_poison.py _work/py/patch_lockzero.py `
        _work/py/patch_sweep.py _work/py/patch_sweep2.py _work/py/patch_sweep3.py `
        _work/py/patch_twopass.py _work/py/patch_zeroval.py `
        _work/py/patch_head_clean.py _work/py/patch_head_twopass.py
git commit -m "tools: route patchers for the clean shape, sweep and two-pass stamping" -m "Each script is the exact edit applied to select_stack_route.cpp while the shape
was being derived: the clean erase shape, the poison/zero-value landing tests,
the GLK_LOCK_ZERO selector, the candidate sweep with its wrap-around index and
the two-pass stamping (first on the patched file, then re-applied on top of HEAD
after the reset)." | Out-String

git log --oneline -6
"--- remaining:"
git status --short
