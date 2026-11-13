$ErrorActionPreference = "Stop"
$repo = "E:\Kirin9000-43499\ghostlock-app"
Set-Location $repo

# --- commit 1: the pre-existing NOP-AN00 port changes (9 files) -------------
git add src/core/kernel/constants.hpp src/core/kernel/target.h `
        src/core/kernel/target_constants.hpp src/core/memory/payload_builder.cpp `
        src/core/race/pi_race.h src/core/race/threads.cpp `
        src/core/session/backend/cve_2026_43499_backend.cpp `
        src/core/support/decls.hpp src/core/support/util.cpp
git commit -m "port(nop-an00): Kirin 9000 / HOS 3.0 target offsets and payload plumbing" -m "NOP-AN00 (5.10.43) porting work carried over: image text base and direct-map
constants, struct offsets from the shipped Image, payload write-layout
algebra, PI race handshake and the CVE-2026-43499 backend stage wiring." | Out-String

# --- commit 2: my minimal route change -------------------------------------
git add src/core/route/select_stack_route.cpp
git commit -m "route(select_stack): panic-free erase shape and two-pass stamping" -m "The erase inside rt_mutex_adjust_prio_chain() is followed unconditionally by
rt_mutex_enqueue(), so the tree has to stay walkable:

* GLK_CLEAN stamps tree = {pc=1, rb_right=R, rb_left=0}.  pc=1 makes
  __rb_parent(pc) NULL, so __rb_change_child() stores the child into
  root->rb_node and __rb_erase_augmented() leaves rebalance NULL (no
  __rb_erase_color(), whose first step dereferences a NULL sibling), and the
  root store lands at lock+8 == the write target.
* R must have zero children because the follow-up enqueue walks it;
  GLK_CLEAN_POISON / GLK_CLEAN_ZEROVAL select the landing probe or an
  all-zero window respectively.
* GLK_TWO_PASS: the fd_set window covers five waiter words per set, so shift 4
  (+0x20..0x40) can never reach tree_entry.rb_parent_color/rb_right/rb_left.
  A second pass at shift 8 fills 0x00..0x20; without it rt_mutex_dequeue()
  sees RB_EMPTY_NODE() and returns without erasing (no write at all).

This file was reset to HEAD first: the earlier +245 lines in it broke the
trigger (no-stamp runs panicked on every attempt).  That version is preserved
as _work/dev/backup_select_stack_route.cpp in the parent repository." | Out-String

git log --oneline -3
git status --short | Select-Object -First 10
