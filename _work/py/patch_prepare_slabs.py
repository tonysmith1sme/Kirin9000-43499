"""GLK_PREPARE_SLABS: mm_cachep keeps up to min_partial empty slabs; only the
excess is handed back to the page allocator.  Eight slabs may all be kept, so let
the count be raised to force discards."""
import io

P = r"ghostlock-app\src\core\support\util.cpp"
s = io.open(P, encoding="utf-8").read()

OLD = """        prepare_ctx.childs.assign(8 * mm_objs_per_slab, 0);
        prepare_ctx.memfds.assign(8 * mm_objs_per_slab, 0);"""
NEW = """        /* SLUB keeps min_partial empty slabs inside the cache and only discards
         * the excess, so the holder count decides whether the leaked slab can
         * ever reach the buddy allocator. */
        const char *slabs_env = std::getenv("GLK_PREPARE_SLABS");
        const size_t prepare_slabs =
                (slabs_env != nullptr && *slabs_env != '\\0')
                        ? static_cast<size_t>(std::strtoul(slabs_env, nullptr, 10))
                        : 8UL;
        prepare_ctx.childs.assign(prepare_slabs * mm_objs_per_slab, 0);
        prepare_ctx.memfds.assign(prepare_slabs * mm_objs_per_slab, 0);"""
assert OLD in s, "prepare ctx anchor missing"
s = s.replace(OLD, NEW, 1)
io.open(P, "w", encoding="utf-8", newline="\n").write(s)
print("patched")
