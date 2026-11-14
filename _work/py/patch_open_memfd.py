"""open_memfd can race with a child that finishes fast (the leak child scans and
exits): /proc/<pid>/mem then returns EACCES and SYSCHK aborts the whole run.
Retry briefly and degrade to -1 instead of dying."""
import io

P = r"ghostlock-app\src\core\support\util.cpp"
s = io.open(P, encoding="utf-8").read()

OLD = """    int32_t open_memfd(pid_t child) {
        std::array < char, 64 > path{};
        snprintf(path.data(), path.size(), "/proc/%d/mem", child);
        return SYSCHK(open(path.data(), O_RDONLY));
    }"""
NEW = """    int32_t open_memfd(pid_t child) {
        std::array < char, 64 > path{};
        snprintf(path.data(), path.size(), "/proc/%d/mem", child);
        /* A child that already finished (the leak child scans and exits within
         * milliseconds) makes the proc entry disappear, and SYSCHK would abort
         * the whole attempt.  Retry, then degrade to -1. */
        for (int32_t attempt = 0; attempt < 32; attempt++) {
            const int32_t fd = open(path.data(), O_RDONLY);
            if (fd >= 0) return fd;
            if (errno != EACCES && errno != ENOENT && errno != ESRCH) break;
            usleep(200);
        }
        pr_warning("open %s failed: %m\\n", path.data());
        return -1;
    }"""
assert OLD in s, "open_memfd anchor missing"
s = s.replace(OLD, NEW, 1)
io.open(P, "w", encoding="utf-8", newline="\n").write(s)
print("patched")
