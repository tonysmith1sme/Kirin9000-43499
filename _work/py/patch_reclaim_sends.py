"""GLK_RECLAIM_SENDS: raise the number of reclaim sends without touching the
heap layout beforehand (the layout is what the chain depends on)."""
import io

P = r"ghostlock-app\src\core\support\util.cpp"
s = io.open(P, encoding="utf-8").read()

OLD = """        for (int32_t i = 0; i < kernel::SKB_RECLAIM_SENDS; i++) {"""
NEW = """        const char *sends_env = std::getenv("GLK_RECLAIM_SENDS");
        const int32_t reclaim_sends =
                (sends_env != nullptr && *sends_env != '\\0')
                        ? static_cast<int32_t>(std::strtol(sends_env, nullptr, 10))
                        : static_cast<int32_t>(kernel::SKB_RECLAIM_SENDS);
        for (int32_t i = 0; i < reclaim_sends; i++) {"""

assert OLD in s, "reclaim loop anchor missing"
s = s.replace(OLD, NEW, 1)
io.open(P, "w", encoding="utf-8", newline="\n").write(s)
print("patched")
