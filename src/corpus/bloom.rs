/// Compact deterministic Bloom filter using FNV-1a and SplitMix64 double hashing.
#[derive(Debug, Clone)]
pub struct BloomFilter {
    bits: Vec<u8>,
    bit_len: usize,
    k: u32,
}

impl BloomFilter {
    pub fn with_capacity(expected_items: usize, bits_per_item: usize) -> Self {
        let items = expected_items.max(64);
        let bpi = bits_per_item.max(8);
        let bit_len = (items * bpi).next_multiple_of(8);
        let k = (((bpi as f64) * std::f64::consts::LN_2).round() as u32).clamp(3, 12);
        Self {
            bits: vec![0u8; bit_len / 8],
            bit_len,
            k,
        }
    }

    pub fn insert(&mut self, key: &str) {
        let (h1, h2) = double_hash(key.as_bytes());
        for i in 0..self.k {
            let idx = (h1.wrapping_add((i as u64).wrapping_mul(h2)) as usize) % self.bit_len;
            self.bits[idx / 8] |= 1u8 << (idx % 8);
        }
    }

    pub fn might_contain(&self, key: &str) -> bool {
        let (h1, h2) = double_hash(key.as_bytes());
        for i in 0..self.k {
            let idx = (h1.wrapping_add((i as u64).wrapping_mul(h2)) as usize) % self.bit_len;
            if (self.bits[idx / 8] & (1u8 << (idx % 8))) == 0 {
                return false;
            }
        }
        true
    }

    pub fn byte_len(&self) -> usize {
        self.bits.len()
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e3779b97f4a7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}

fn double_hash(bytes: &[u8]) -> (u64, u64) {
    let h1 = fnv1a_64(bytes);
    let h2 = splitmix64(h1 ^ (bytes.len() as u64)) | 1;
    (h1, h2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bloom_filter_has_zero_false_negatives() {
        let mut bf = BloomFilter::with_capacity(500, 12);
        let keys = ["pypi:colourama", "npm:crossenv", "cargo:fake-serde"];
        for k in keys {
            bf.insert(k);
        }
        for k in keys {
            assert!(bf.might_contain(k));
        }
        assert!(!bf.might_contain("pypi:requests"));
    }
}
