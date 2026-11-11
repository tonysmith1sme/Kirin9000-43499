p = r'E:\Kirin9000-43499\ghostlock-app\src\core\session\backend\cve_2026_43499_backend.cpp'
s = open(p, encoding='utf-8').read()

old = """        attack::timer_mark("  heap spray done");
        Status routed = route::middleware::run_middleware_route(session, request);"""
new = """        attack::timer_mark("  heap spray done");
        /* Async-death probe: if the panic is deferred from the spray itself it
         * will land inside this sleep, before the next line is emitted. */
        usleep(500000);
        pr_info("  post-spray settle ok\\n");
        Status routed = route::middleware::run_middleware_route(session, request);"""
assert old in s
s = s.replace(old, new, 1)
if '#include <unistd.h>' not in s:
    s = s.replace('#include "common.h"', '#include "common.h"\n#include <unistd.h>', 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('post-spray settle probe added')
