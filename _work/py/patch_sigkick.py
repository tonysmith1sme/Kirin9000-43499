#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Port the nova6 5.10 choreography (Eknight-Eutopia/GhostLock-Huawei-HWWLZ
src/main.c, PSELECT_WAITER_LAYOUT_5_10):

  1. waiter installs a SIGUSR1 handler and unblocks it, so the pselect can be
     *interrupted* -- the signal frame shifts the kernel stack and that is the
     layout in which the fd_set stamp actually lands on the freed waiter;
  2. after CMP_REQUEUE_PI returns EDEADLK the racer does FUTEX_WAKE + tkill on
     the waiter, so the leftover pi_blocked_on is consumed before the wait
     timeout path cleans it;
  3. the consumer tkill()s the waiter after each successful sched_setattr, to
     kick it out of the pselect overlay.
"""
import io

P = r'E:\Kirin9000-43499\ghostlock-app\src\core\race\threads.cpp'
s = io.open(P, encoding='utf-8').read()

# --- 1. waiter: SIGUSR1 handler + unblock --------------------------------
OLD1 = '''        int32_t tid = static_cast<int32_t>(syscall(SYS_gettid));
        race->waiter_tid.store(tid);'''
NEW1 = '''        int32_t tid = static_cast<int32_t>(syscall(SYS_gettid));
        race->waiter_tid.store(tid);
        /* 5.10 choreography (nova6 port): a signal handler plus an unblocked
         * SIGUSR1 lets the pselect be interrupted on demand.  The signal frame
         * shifts the kernel stack, which is the layout in which the fd_set
         * stamp lands on the freed futex waiter; without it only the first
         * fd_set buffer overlaps and waiter->lock is never written. */
        if (std::getenv("GLK_SIGKICK") != nullptr) {
            struct sigaction sa;
            (void) memset(&sa, 0, sizeof(sa));
            sa.sa_handler = sigkick_handler;
            (void) sigemptyset(&sa.sa_mask);
            (void) sigaction(SIGUSR1, &sa, nullptr);
            sigset_t unblock;
            (void) sigemptyset(&unblock);
            (void) sigaddset(&unblock, SIGUSR1);
            (void) pthread_sigmask(SIG_UNBLOCK, &unblock, nullptr);
        }'''
assert OLD1 in s
s = s.replace(OLD1, NEW1, 1)

# --- helper + headers ----------------------------------------------------
OLD0 = '''namespace ghostlock::race {
    void *waiter_thread(void *arg) {'''
NEW0 = '''#include <csignal>
#include <cstring>

namespace ghostlock::race {
    namespace {
        void sigkick_handler(int) {}

        void kick_waiter(int32_t tid, const char *why) {
            const long kick = syscall(SYS_tkill, tid, SIGUSR1);
            pr_info("sigkick %s tid=%d ret=%ld errno=%d\\n", why, tid, kick, errno);
        }
    } // namespace

    void *waiter_thread(void *arg) {'''
assert OLD0 in s
s = s.replace(OLD0, NEW0, 1)

# --- 2. after CMP_REQUEUE_PI: wake + tkill ------------------------------
OLD2 = '''    pr_info("[route] CMP_REQUEUE_PI ret=%ld errno=%d; waiting route_done\\n",
            rq, errno);'''
NEW2 = '''    pr_info("[route] CMP_REQUEUE_PI ret=%ld errno=%d; waiting route_done\\n",
            rq, errno);
    if (std::getenv("GLK_SIGKICK") != nullptr && rq != 0) {
        /* EDEADLK is the trigger: remove_waiter() dropped the tree node but
         * left pi_blocked_on dangling.  Wake the waiter off the futex and
         * interrupt it so the leftover is consumed before the wait timeout
         * path cleans it up (nova6 port's PSELECT_WAITER_LAYOUT_5_10). */
        const long wk = support::futex_op(&wait_futex, FUTEX_WAKE, 1, nullptr, nullptr, 0);
        pr_info("[route] post-EDEADLK FUTEX_WAKE ret=%ld\\n", wk);
        kick_waiter(waiter_tid.load(), "wake");
    }'''
assert OLD2 in s
s = s.replace(OLD2, NEW2, 1)

# --- 3. consumer: tkill after a successful sched_setattr ----------------
OLD3 = '''                    if (sched_ret == 0) race->consumer_success.fetch_add(1);'''
NEW3 = '''                    if (sched_ret == 0) {
                        race->consumer_success.fetch_add(1);
                        if (!side_drive && std::getenv("GLK_SIGKICK") != nullptr)
                            kick_waiter(tid, "punch");
                    }'''
assert OLD3 in s
s = s.replace(OLD3, NEW3, 1)

io.open(P, 'w', encoding='utf-8', newline='\n').write(s)
print('SIGKICK choreography added')
