"""Make the payload delta/bias consistent at runtime.

The page-planted fields are written at skb_buf + chunk_bias + off, while the
fake-object addresses are computed as base + SKB_DATA_DELTA + off.  With
SKB_DATA_DELTA=-0xe80 and SKB_FRAG_BIAS=0 the kernel is handed pointers 0xe80
before the data it should see.  GLK_DELTA0 / GLK_BIAS_E80 let us pick a
consistent pair without rebuilding twice.
"""

p = r'E:\Kirin9000-43499\ghostlock-app\src\core\support\util.cpp'
s = open(p, encoding='utf-8').read()

old = """        long long payload_delta = tcp_layout ? 0 : kernel::SKB_DATA_DELTA;
        size_t chunk_bias = tcp_layout ? 0xe80 : static_cast<size_t>(kernel::SKB_FRAG_BIAS);"""
new = """        /* GLK_DELTA0 forces payload_base == base; GLK_BIAS_E80 shifts the write
         * window to match the stock SKB_DATA_DELTA.  Only one of them may be
         * active: the pair must agree with where the kernel actually puts the
         * skb data. */
        const bool delta0 = std::getenv("GLK_DELTA0") != nullptr;
        const bool bias_e80 = std::getenv("GLK_BIAS_E80") != nullptr;
        long long payload_delta =
                tcp_layout ? 0 : (delta0 ? 0 : kernel::SKB_DATA_DELTA);
        size_t chunk_bias = tcp_layout
                                ? 0xe80
                                : (bias_e80 ? 0xe80
                                            : static_cast<size_t>(kernel::SKB_FRAG_BIAS));"""
assert old in s
s = s.replace(old, new, 1)
open(p, 'w', encoding='utf-8', newline='\n').write(s)
print('delta/bias knobs added: GLK_DELTA0 / GLK_BIAS_E80')
