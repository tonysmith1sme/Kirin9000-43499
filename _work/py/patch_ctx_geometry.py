"""The page contexts must hold exactly upstream's object counts.

SPRAY_SCALE only divided `childs`, so `childs` and `memfds` ended up different
lengths and pre/post collapsed from 33/34 objects to 4/4 -- which is precisely
why the leaked slab kept foreign mm_structs and could never reach the buddy.
"""
import io

P = r"ghostlock-app\src\core\support\util.cpp"
s = io.open(P, encoding="utf-8").read()

OLD = """    void prepare_ctxs(void) {
        prepare_ctx.childs.assign(SPRAY_SCALE(8 * mm_objs_per_slab), 0);
        prepare_ctx.memfds.assign(8 * mm_objs_per_slab, 0);

        spray_ctx.childs.assign(SPRAY_SCALE((1 + kernel::MM_PARTIALS) * mm_objs_per_slab), 0);
        spray_ctx.memfds.assign((1 + kernel::MM_PARTIALS) * mm_objs_per_slab, 0);

        pre_ctx.childs.assign(SPRAY_SCALE(mm_objs_per_slab - 1), 0);
        pre_ctx.memfds.assign(mm_objs_per_slab - 1, 0);

        post_ctx.childs.assign(SPRAY_SCALE(mm_objs_per_slab), 0);
        post_ctx.memfds.assign(mm_objs_per_slab, 0);
    }"""

NEW = """    void prepare_ctxs(void) {
        /* These counts are not tuning knobs, they are the geometry of "fill a
         * whole slab with our mm_structs":
         *   prepare = 8 slabs (exhaust the partial lists)
         *   spray   = 1 + MM_PARTIALS slabs (keep the cache allocating)
         *   pre     = objs-1  -- together with the leak child exactly one slab
         *   post    = objs    -- the following slab, kept alive on purpose
         * SPRAY_SCALE used to divide only `childs`, leaving it shorter than
         * `memfds` and collapsing pre/post to 4 objects each, so the leaked slab
         * always kept foreign mm_structs and never returned to the buddy. */
        prepare_ctx.childs.assign(8 * mm_objs_per_slab, 0);
        prepare_ctx.memfds.assign(8 * mm_objs_per_slab, 0);

        spray_ctx.childs.assign((1 + kernel::MM_PARTIALS) * mm_objs_per_slab, 0);
        spray_ctx.memfds.assign((1 + kernel::MM_PARTIALS) * mm_objs_per_slab, 0);

        pre_ctx.childs.assign(mm_objs_per_slab - 1, 0);
        pre_ctx.memfds.assign(mm_objs_per_slab - 1, 0);

        post_ctx.childs.assign(mm_objs_per_slab, 0);
        post_ctx.memfds.assign(mm_objs_per_slab, 0);
        pr_info("ctx geometry: objs/slab=%zu prepare=%zu spray=%zu pre=%zu post=%zu\\n",
                static_cast<size_t>(mm_objs_per_slab),
                prepare_ctx.memfds.size(), spray_ctx.memfds.size(),
                pre_ctx.memfds.size(), post_ctx.memfds.size());
    }"""

assert OLD in s, "prepare_ctxs anchor missing"
s = s.replace(OLD, NEW, 1)
io.open(P, "w", encoding="utf-8", newline="\n").write(s)
print("patched")
