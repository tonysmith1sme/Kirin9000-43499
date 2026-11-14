"""Free the other page contexts *before* the leak memfd, so the leaked slab is
the last block handed back to the buddy and the reclaim send takes it (LIFO).
Currently GLK_FREE_ALL runs after close(leak_memfd), which puts prepare_ctx's
eight slabs on top of the free list instead."""
import io

P = r"ghostlock-app\src\core\support\util.cpp"
lines = io.open(P, encoding="utf-8").read().split("\n")


def find(pred, start=0):
    for i in range(start, len(lines)):
        if pred(lines[i]):
            return i
    return -1


begin = find(lambda l: l.strip().startswith("/* GLK_FREE_ALL:"))
assert begin > 0, "free-all comment not found"
end = find(lambda l: 'GLK_DOUBLE_LEAK' in l, begin)
assert end > begin, "double-leak block not found"
block = lines[begin:end]
while block and block[-1].strip() == "":
    block.pop()

anchor = find(lambda l: "Reap the snitch child's memfd" in l)
assert anchor > 0, "leak memfd comment not found"

del lines[begin:end]
insert_at = find(lambda l: "Reap the snitch child's memfd" in l)
assert insert_at > 0

io.open(P, "w", encoding="utf-8", newline="\n").write(
    "\n".join(lines[:insert_at] + block + lines[insert_at:]))
print("moved free-all before the leak memfd close:", len(block), "lines")
