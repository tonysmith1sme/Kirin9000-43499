"""Log each reclaim send: if sendmsg short-sends or fails, no new order-3 page is
allocated and the whole 'take the freed block' idea never gets a chance."""
import io

P = r"ghostlock-app\src\core\support\util.cpp"
s = io.open(P, encoding="utf-8").read()

OLD = """        for (int32_t i = 0; i < kernel::SKB_RECLAIM_SENDS; i++) {
            errno = 0;
            ssize_t sent = sendmsg(reclaim_sv[0], &msg, MSG_DONTWAIT);
            if (sent <= 0) {
                break;
            }
        }"""

NEW = """        for (int32_t i = 0; i < kernel::SKB_RECLAIM_SENDS; i++) {
            errno = 0;
            ssize_t sent = sendmsg(reclaim_sv[0], &msg, MSG_DONTWAIT);
            pr_info("reclaim send %d: %zd (want %#lx) errno=%d\\n", i, sent,
                    static_cast<unsigned long>(msg.msg_iov->iov_len), errno);
            if (sent <= 0) {
                break;
            }
        }"""

assert OLD in s, "reclaim loop anchor missing"
s = s.replace(OLD, NEW, 1)
io.open(P, "w", encoding="utf-8", newline="\n").write(s)
print("patched")
