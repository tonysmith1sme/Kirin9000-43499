p = r'E:\Kirin9000-43499\ghostlock-app\src\core\race\threads.cpp'
s = open(p, encoding='utf-8').read()

old = """    Status run_main_route_threads(const memory::WriteRequest &request) {
        reset_main_route_state();
        pr_info("[route] creating waiter/owner/consumer\\n");
        int32_t error = session::g_exploit_session.race.start_threads(
            waiter_thread, owner_thread, consumer_thread, &request);"""

new = """    Status run_main_route_threads(const memory::WriteRequest &request) {
        pr_info("[route] reset begin\\n");
        reset_main_route_state();
        pr_info("[route] reset done; creating waiter/owner/consumer\\n");
        int32_t error = session::g_exploit_session.race.start_threads(
            waiter_thread, owner_thread, consumer_thread, &request);
        pr_info("[route] start_threads returned error=%d\\n", error);"""

assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('probes added around reset/thread creation')
