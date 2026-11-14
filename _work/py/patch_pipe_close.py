"""Free only the reclaim sockets, keeping the page bookkeeping (base and the
fake_* pointers) that the route reads afterwards.  close_reclaim_sockets()
destroys all of it, which made every later attempt fail the layout check."""
import io

P = r"ghostlock-app\src\core\support\util.cpp"
s = io.open(P, encoding="utf-8").read()

OLD = """        if (std::getenv("GLK_PIPE_STATION") != nullptr) {
            close_reclaim_sockets();"""

NEW = """        if (std::getenv("GLK_PIPE_STATION") != nullptr) {
            /* Only the sockets may go: heap.current.destroy() would also wipe
             * the base and fake_* pointers the route reads afterwards. */
            for (auto &reclaim_fd : reclaim_sv) {
                if (reclaim_fd >= 0) {
                    (void) close(reclaim_fd);
                    reclaim_fd = -1;
                }
            }"""

assert OLD in s, "pipe station anchor missing"
s = s.replace(OLD, NEW, 1)
io.open(P, "w", encoding="utf-8", newline="\n").write(s)
print("patched")
