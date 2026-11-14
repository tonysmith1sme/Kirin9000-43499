"""The reclaim send must be SKB_RECLAIM_SIZE (ORDER3_SIZE - SKB_DATA_DELTA =
0x8E80), not SKB_SEND_SIZE (0x10000): with payload_delta = -0xE80 the payload
buffer starts 0xE80 before the block base, so 0x8E80 bytes cover exactly one
32 KiB block.  Sending 0x10000 makes the skb span two blocks and the block the
harness believes it owns is not the one the page allocator hands out.
"""
import io

CONST = r"ghostlock-app\src\core\kernel\constants.hpp"
s = io.open(CONST, encoding="utf-8").read()

OLD = "inline constexpr unsigned long SKB_SEND_SIZE = ORDER3_SIZE * 2;"
NEW = (OLD +
       "\n/* One 32 KiB block exactly: the payload buffer starts SKB_DATA_DELTA\n"
       " * before the block base, so the block spans [base+delta, base+delta+size). */\n"
       "inline constexpr unsigned long SKB_RECLAIM_SIZE =\n"
       "        ORDER3_SIZE - static_cast<unsigned long>(-SKB_DATA_DELTA);")
assert OLD in s, "SKB_SEND_SIZE anchor missing"
s = s.replace(OLD, NEW, 1)
io.open(CONST, "w", encoding="utf-8", newline="\n").write(s)

UTIL = r"ghostlock-app\src\core\support\util.cpp"
u = io.open(UTIL, encoding="utf-8").read()

# both iovec setups use the payload send length
OLD_IOV = """            iov.iov_base = skb_buf();
            iov.iov_len = kernel::SKB_SEND_SIZE;"""
NEW_IOV = """            iov.iov_base = skb_buf();
            iov.iov_len = kernel::SKB_RECLAIM_SIZE;"""
count = u.count(OLD_IOV)
assert count == 2, "expected two iovec setups, found %d" % count
u = u.replace(OLD_IOV, NEW_IOV)

OLD_LOG = """        pr_info("[spray] payload ready +%lldms\\n", ms_since(&t_spray));"""
NEW_LOG = """        pr_info("[spray] payload ready send=%#lx delta=%lld +%lldms\\n",
                static_cast<unsigned long>(kernel::SKB_RECLAIM_SIZE),
                static_cast<long long>(kernel::SKB_DATA_DELTA), ms_since(&t_spray));"""
assert OLD_LOG in u
u = u.replace(OLD_LOG, NEW_LOG, 1)

io.open(UTIL, "w", encoding="utf-8", newline="\n").write(u)
print("patched constants and iovec")
