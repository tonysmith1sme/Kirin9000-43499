p = r'E:\Kirin9000-43499\ghostlock-app\src\core\kernel\target_constants.hpp'
s = open(p, encoding='utf-8').read()

# Image base of THIS device (kallsyms_relative_base == _text link address).
s = s.replace('inline constexpr std::uintptr_t kImageTextBase = 0xffffffc080000000ULL;',
              'inline constexpr std::uintptr_t kImageTextBase = 0xffffffc010000000ULL;')
s = s.replace('static_assert(address::kImageTextBase == 0xffffffc080000000ULL);',
              'static_assert(address::kImageTextBase == 0xffffffc010000000ULL);')

# VA_BITS=39 with a 256G linear map: PAGE_END = 0xffffffc000000000 and
# VMEMMAP_START = -VMEMMAP_SIZE - SZ_2M = 0xfffffffeffe00000.
s = s.replace('inline constexpr std::uintptr_t kDirectMapEnd = 0xffffff9000000000ULL;',
              'inline constexpr std::uintptr_t kDirectMapEnd = 0xffffffc000000000ULL;')
s = s.replace('inline constexpr std::uintptr_t kVmemmapStart = 0xfffffffe00000000ULL;',
              'inline constexpr std::uintptr_t kVmemmapStart = 0xfffffffeffe00000ULL;')

open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('target_constants.hpp patched for NOP-AN00')
