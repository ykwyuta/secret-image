//! 鍵つきの擬似乱数置換 (`[0, n)` 上の全単射)。
//!
//! 画素のどのチャンネルにデータを載せるかを決めるのに使う。巨大な画像 (数千万サンプル) でも
//! 置換表を作らずに O(1) メモリで `i 番目に使うサンプル` を求められるよう、
//! 2 の冪の領域上の平衡 Feistel 網に cycle-walking を組み合わせている
//! (領域は n 以上 4n 未満なので、範囲外に出ても平均 4 回以内で戻る)。

const ROUNDS: usize = 8;

pub struct Permutation {
    n: u64,
    half_bits: u32,
    half_mask: u64,
    keys: [u64; ROUNDS],
}

/// 64 bit の混合関数 (MurmurHash3 の fmix64)。
#[inline]
fn fmix64(mut x: u64) -> u64 {
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    x ^= x >> 33;
    x
}

impl Permutation {
    /// `key` (任意長) で決まる `[0, n)` 上の置換。`n` は 1 以上。
    pub fn new(n: u64, key: &[u8]) -> Self {
        assert!(n > 0, "empty domain");
        let bits = 64 - (n - 1).leading_zeros();
        let half_bits = bits.div_ceil(2).max(1);
        // 鍵の各バイトを順に吸収してラウンド鍵を作る
        let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ key.len() as u64;
        for chunk in key.chunks(8) {
            let mut w = [0u8; 8];
            w[..chunk.len()].copy_from_slice(chunk);
            state = fmix64(state ^ u64::from_le_bytes(w)).wrapping_add(0x632b_e59b_d9b4_e019);
        }
        let mut keys = [0u64; ROUNDS];
        for (r, k) in keys.iter_mut().enumerate() {
            state = fmix64(state.wrapping_add(0x9e37_79b9_7f4a_7c15).wrapping_add(r as u64));
            *k = state;
        }
        Permutation { n, half_bits, half_mask: (1u64 << half_bits) - 1, keys }
    }

    pub fn len(&self) -> u64 {
        self.n
    }

    #[inline]
    fn feistel(&self, x: u64) -> u64 {
        let mut l = x >> self.half_bits;
        let mut r = x & self.half_mask;
        for &k in &self.keys {
            let f = fmix64(r ^ k) & self.half_mask;
            (l, r) = (r, l ^ f);
        }
        (l << self.half_bits) | r
    }

    /// `i` (< n) の行き先。
    #[inline]
    pub fn apply(&self, i: u64) -> u64 {
        debug_assert!(i < self.n);
        let mut x = self.feistel(i);
        while x >= self.n {
            x = self.feistel(x);
        }
        x
    }
}

/// 小さな擬似乱数生成器 (xorshift64*)。LSB マッチングの ±1 の選択に使う。
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(fmix64(seed) | 1)
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    #[inline]
    pub fn coin(&mut self) -> bool {
        self.next_u64() >> 63 == 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_bijection() {
        for n in [1u64, 2, 3, 7, 64, 100, 1000, 4097, 12345] {
            let p = Permutation::new(n, b"test key");
            let mut seen = vec![false; n as usize];
            for i in 0..n {
                let j = p.apply(i) as usize;
                assert!(!seen[j], "n={n}: {j} twice");
                seen[j] = true;
            }
        }
    }

    #[test]
    fn depends_on_key() {
        let a = Permutation::new(100_000, b"key a");
        let b = Permutation::new(100_000, b"key b");
        let same = (0..1000).filter(|&i| a.apply(i) == b.apply(i)).count();
        assert!(same < 5, "{same}");
    }
}
