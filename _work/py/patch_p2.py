"""P2: drive the PI chain from the top instead of via sched_setattr."""

# 1) a second PI futex owned by the waiter thread ---------------------------------
p = r'E:\Kirin9000-43499\ghostlock-app\src\core\race\pi_race.h'
s = open(p, encoding='utf-8').read()
old = '        uint32_t chain_futex = 0;'
new = ('        uint32_t chain_futex = 0;\n'
       '        /* P2: owned by the waiter thread; a third thread blocking on it\n'
       '         * makes task_blocks_on_rt_mutex() walk the chain from the top. */\n'
       '        uint32_t side_futex = 0;')
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)

# 2) waiter thread owns it before parking ----------------------------------------
p2 = r'E:\Kirin9000-43499\ghostlock-app\src\core\race\threads.cpp'
t = open(p2, encoding='utf-8').read()
old2 = """        race->waiter_waiting.store(1);
        support::futex_op(&race->wait_futex, FUTEX_WAIT_REQUEUE_PI, 0, &timeout,
                          &race->target_futex, 0);"""
new2 = """        /* P2: own a separate PI futex so a third thread can drive the chain
         * through task_blocks_on_rt_mutex() later (chwalk=0). */
        if (std::getenv("GLK_DRIVE") != nullptr) {
            struct timespec lto = {.tv_sec = 0, .tv_nsec = 50000000};
            long side = support::futex_op(&race->side_futex, FUTEX_LOCK_PI, 0, &lto,
                                          nullptr, 0);
            pr_info("[p2] waiter owns side_futex ret=%ld errno=%d\\n", side, errno);
        }
        race->waiter_waiting.store(1);
        support::futex_op(&race->wait_futex, FUTEX_WAIT_REQUEUE_PI, 0, &timeout,
                          &race->target_futex, 0);"""
assert old2 in t
t = t.replace(old2, new2, 1)

# 3) consumer: side drive replaces sched_setattr --------------------------------
old3 = """                    long sched_ret = std::getenv("GLK_NO_CONSUMER") != nullptr
                                             ? -1
                                             : support::sched_setattr_tid(tid, consumer_nice);"""
new3 = """                    const bool side_drive =
                            std::getenv("GLK_DRIVE") != nullptr;
                    long sched_ret;
                    if (side_drive) {
                        /* Block on the futex the waiter thread owns: the kernel
                         * enters rt_mutex_adjust_prio_chain() from
                         * task_blocks_on_rt_mutex() with chwalk=0. */
                        struct timespec sto = {.tv_sec = 0, .tv_nsec = 3000000};
                        sched_ret = support::futex_op(&race->side_futex, FUTEX_LOCK_PI, 0,
                                                      &sto, nullptr, 0);
                        if (sched_ret == 0) {
                            (void) support::futex_op(&race->side_futex, FUTEX_UNLOCK_PI,
                                                     0, nullptr, nullptr, 0);
                            sched_ret = 0;
                        } else {
                            sched_ret = -1;
                        }
                    } else {
                        sched_ret = std::getenv("GLK_NO_CONSUMER") != nullptr
                                            ? -1
                                            : support::sched_setattr_tid(tid, consumer_nice);
                    }"""
assert old3 in t
t = t.replace(old3, new3, 1)
open(p2, 'w', encoding='utf-8', newline='\n').write(t)
print('P2 wired: GLK_DRIVE=1 -> side-futex drive')
