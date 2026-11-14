import json

ks = json.load(open(r"_work\out\kallsyms.json"))
b = ks['relative_base']
offs = sorted({v[0] - b for v in ks['syms'].values() if 0 <= v[0] - b < 0x2500000})

out = [r"#pragma once", "", "#include <cstdint>", "", "namespace ghostlock::route::detail",
       "{", "/* Generated from the 5.10.43 kallsyms dump: every text-range symbol start.",
       " * The perf slide probe needs them because a sampled IP is only meaningful if",
       " * we can subtract a real function start from it. */",
       "inline constexpr uint32_t kTextOffsets[] = {"]
line = []
for i, o in enumerate(offs):
    line.append("0x%x," % o)
    if len(line) == 10:
        out.append("    " + " ".join(line))
        line = []
if line:
    out.append("    " + " ".join(line))
out.append("};")
out.append("inline constexpr uint32_t kTextOffsetCount = %d;" % len(offs))
out.append("} /* namespace */")
out.append("")

path = r"ghostlock-app\src\core\route\kallsyms_text_offsets.h"
open(path, 'w', encoding='utf-8', newline='\n').write("\n".join(out))
print("wrote", path, "with", len(offs), "offsets")
