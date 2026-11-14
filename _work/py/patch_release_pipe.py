import io

# 1) PiRace: release fd handed to the consumer
p = r"ghostlock-app\src\core\race\pi_race.h"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"
old = "        std::atomic<int32_t> consumer_fire;"
assert old in s
new = nl.join([
    old,
    "        /* GLK_RELEASE_PIPE: the consumer writes one byte to this fd after",
    "         * its PI-chain call, releasing the pselect that is blocking on the",
    "         * read end.  That makes the fd_set copy and the chain overlap",
    "         * deterministically instead of by chance. */",
    "        std::atomic<int32_t> release_fd;",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)

# 2) consumer: write the release byte after a successful chain call
p = r"ghostlock-app\src\core\race\threads.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"
old = "                    if (sched_ret == 0) race->consumer_success.fetch_add(1);"
assert old in s
new = nl.join([
    "                    if (sched_ret == 0) race->consumer_success.fetch_add(1);",
    "                    /* Release the blocked pselect now that the chain has run",
    "                     * against the fd_set copy sitting on the kernel stack. */",
    "                    const int32_t rel = race->release_fd.load();",
    "                    if (rel > 0) {",
    "                        const char byte = 1;",
    "                        (void)!::write(rel, &byte, 1);",
    "                    }",
])
s = s.replace(old, new, 1)
if "#include <unistd.h>" not in s:
    s = s.replace('#include "race/pi_race.h"', '#include <unistd.h>' + nl + '#include "race/pi_race.h"', 1)
open(p, 'w', encoding='utf-8', newline='').write(s)

# 3) route: publish the fd and drop the consumer delay
p = r"ghostlock-app\src\core\route\select_stack_route.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"
old = "            race->consumer_go.store(attempt);"
assert old in s
new = nl.join([
    "            if (std::getenv(\"GLK_RELEASE_PIPE\") != nullptr) {",
    "                race->release_fd.store(pipe_write.get());",
    "                race->route_delay_usec.store(0);",
    "            } else {",
    "                race->release_fd.store(0);",
    "            }",
    "            race->consumer_go.store(attempt);",
])
s = s.replace(old, new, 1)
# keep the local delay variable in sync
s = s.replace("            uint32_t delay_usec = route::route_delay_usec(this, attempt);",
              "            uint32_t delay_usec = std::getenv(\"GLK_RELEASE_PIPE\") != nullptr\n"
              "                                         ? 0\n"
              "                                         : route::route_delay_usec(this, attempt);", 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("release-pipe handshake wired")
