p = r'E:\Kirin9000-43499\ghostlock-app\src\core\support\util.cpp'
s = open(p, encoding='utf-8').read()

old = """                put64(p, kernel::W0_OFF + 0x30, waiter_task); /* task */
                put64(p, kernel::W0_OFF + 0x38, (session::g_exploit_session.heap.current.fake_lock)); /* lock */
                put32(p, kernel::W0_OFF + 0x40, 0); /* wake_state */
                put32(p, kernel::W0_OFF + 0x44, kernel::FAKE_WAITER_PRIO); /* prio */
                put64(p, kernel::W0_OFF + 0x48, 0); /* deadline */
                put64(p, kernel::W0_OFF + 0x50, 0); /* ww_ctx */"""

new = """                put64(p, kernel::W0_OFF + 0x30, waiter_task); /* task */
                put64(p, kernel::W0_OFF + 0x38, (session::g_exploit_session.heap.current.fake_lock)); /* lock */
                /* NOP-AN00 5.10 rt_mutex_waiter layout: major_prio 0x40,
                 * major_only 0x44, prio 0x48, deadline 0x50.  The 6.1 order
                 * (wake_state 0x40 / prio 0x44 / deadline 0x48) left prio at 0,
                 * which made rt_mutex_getprio() demand a priority change on the
                 * fake task and crashed in rt_mutex_setprio(). */
                put32(p, kernel::W0_OFF + 0x40, 0); /* major_prio */
                put32(p, kernel::W0_OFF + 0x44, 0); /* major_only */
                put32(p, kernel::W0_OFF + 0x48, kernel::FAKE_WAITER_PRIO); /* prio */
                put64(p, kernel::W0_OFF + 0x50, 0); /* deadline */"""

assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('fake_w0: prio moved to 0x48 (5.10 layout)')
