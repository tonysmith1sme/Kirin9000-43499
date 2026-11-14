import io

# 1) add consumer_fire to PiRace
p = r"ghostlock-app\src\core\race\pi_race.h"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"
old = "        std::atomic<int32_t> consumer_go;"
assert old in s
new = nl.join([
    "        std::atomic<int32_t> consumer_go;",
    "        /* GLK_ORDERED: the route raises consumer_go to announce the sequence",
    "         * and only raises consumer_fire after every pselect pass has stamped",
    "         * the stale waiter, so the PI chain cannot run against an unstamped",
    "         * frame. */",
    "        std::atomic<int32_t> consumer_fire;",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)

# 2) consumer waits for consumer_fire when ordered
p = r"ghostlock-app\src\core\race\threads.cpp"
s = open(p, encoding='utf-8', newline='').read()
nl = "\r\n" if "\r\n" in s else "\n"
old = nl.join([
    "            seen = seq;",
    "            int32_t tid = race->waiter_tid.load();",
])
assert old in s, "consumer seq body not found"
new = nl.join([
    "            seen = seq;",
    "            if (std::getenv(\"GLK_ORDERED\") != nullptr) {",
    "                /* Wait until the route has finished stamping the stale waiter. */",
    "                while (!race->consumer_stop.load() &&",
    "                       race->consumer_fire.load() != seq) {",
    "                    __asm__ volatile(\"yield\" ::: \"memory\");",
    "                }",
    "            }",
    "            int32_t tid = race->waiter_tid.load();",
])
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='').write(s)
print("ordered handshake added to the consumer")
