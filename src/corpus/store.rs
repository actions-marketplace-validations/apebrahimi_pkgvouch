use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;

use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};

use crate::corpus::bktree::BkTree;
use crate::corpus::bloom::BloomFilter;
use crate::parser::Ecosystem;

const CORPUS_MAGIC: &[u8; 8] = b"PKGV0001";
const EMBEDDED_CORPUS: &[u8] = include_bytes!("../../data/corpus.bin");

#[derive(Debug, Clone)]
pub struct CorpusError(pub String);

impl fmt::Display for CorpusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "corpus error: {}", self.0)
    }
}

impl std::error::Error for CorpusError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusStats {
    pub built_at: String,
    pub source: String,
    pub sha256_prefix: String,
    pub top_pypi: usize,
    pub top_npm: usize,
    pub top_cargo: usize,
    pub top_go: usize,
    pub mal_total: usize,
    pub slop_total: usize,
}

#[derive(Debug)]
struct EcoIndex {
    top_list: Vec<String>,
    top_set: HashSet<String>,
    malicious: HashMap<String, String>,
    slopsquats: HashMap<String, String>,
    bktree: OnceLock<BkTree>,
}

impl Default for EcoIndex {
    fn default() -> Self {
        Self {
            top_list: Vec::new(),
            top_set: HashSet::new(),
            malicious: HashMap::new(),
            slopsquats: HashMap::new(),
            bktree: OnceLock::new(),
        }
    }
}

impl EcoIndex {
    fn bktree(&self) -> &BkTree {
        self.bktree
            .get_or_init(|| BkTree::build(self.top_list.iter().cloned()))
    }
}

#[derive(Debug)]
pub struct Corpus {
    pypi: EcoIndex,
    npm: EcoIndex,
    cargo: EcoIndex,
    go: EcoIndex,
    mal_bloom: BloomFilter,
    built_at: String,
    source: String,
    sha256_prefix: String,
}

impl Corpus {
    /// Loads the corpus from an optional cached file override (`~/.cache/pkgvouch/corpus.bin`),
    /// falling back to the embedded compile-time corpus if absent or invalid.
    pub fn load_default(cache_override: Option<&Path>) -> Result<Self, CorpusError> {
        if let Some(path) = cache_override {
            if path.is_file() {
                if let Ok(bytes) = fs::read(path) {
                    if let Ok(corpus) = Self::from_bytes(&bytes, path.display().to_string()) {
                        return Ok(corpus);
                    }
                }
            }
        }
        Self::from_bytes(EMBEDDED_CORPUS, "embedded".to_string())
    }

    pub fn from_bytes(raw: &[u8], source: String) -> Result<Self, CorpusError> {
        if raw.len() < 40 || &raw[0..8] != CORPUS_MAGIC {
            return Err(CorpusError("invalid corpus header magic".to_string()));
        }
        let expected_sha = &raw[8..40];
        let compressed = &raw[40..];
        let actual_sha = Sha256::digest(compressed);
        if actual_sha.as_slice() != expected_sha {
            return Err(CorpusError("corpus SHA-256 integrity mismatch".to_string()));
        }

        let file_sha = hex::encode(Sha256::digest(raw));
        let mut decoder = GzDecoder::new(compressed);
        let mut text = String::new();
        decoder
            .read_to_string(&mut text)
            .map_err(|e| CorpusError(format!("gzip decode failed: {e}")))?;

        let mut corpus = Self {
            pypi: EcoIndex::default(),
            npm: EcoIndex::default(),
            cargo: EcoIndex::default(),
            go: EcoIndex::default(),
            mal_bloom: BloomFilter::with_capacity(20_000, 12),
            built_at: "unknown".to_string(),
            source,
            sha256_prefix: file_sha.chars().take(16).collect(),
        };

        for line in text.lines() {
            if let Some(meta) = line.strip_prefix("# meta ") {
                for tok in meta.split_whitespace() {
                    if let Some(ts) = tok.strip_prefix("built_at=") {
                        corpus.built_at = ts.to_string();
                    }
                }
                continue;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.splitn(4, ':');
            let kind = parts.next().unwrap_or("");
            let eco_str = parts.next().unwrap_or("");
            let name = parts.next().unwrap_or("");
            let extra = parts.next().unwrap_or("");
            let Some(eco) = Ecosystem::parse(eco_str) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let idx = corpus.eco_mut(eco);
            match kind {
                "T" => {
                    if idx.top_set.insert(name.to_string()) {
                        idx.top_list.push(name.to_string());
                    }
                }
                "M" => {
                    let adv = if extra.is_empty() {
                        "MAL-CORPUS"
                    } else {
                        extra
                    };
                    idx.malicious.insert(name.to_string(), adv.to_string());
                    corpus.mal_bloom.insert(&format!("{eco_str}:{name}"));
                }
                "S" => {
                    idx.slopsquats.insert(name.to_string(), extra.to_string());
                }
                _ => {}
            }
        }

        Ok(corpus)
    }

    fn eco(&self, eco: Ecosystem) -> &EcoIndex {
        match eco {
            Ecosystem::Pypi => &self.pypi,
            Ecosystem::Npm => &self.npm,
            Ecosystem::Cargo => &self.cargo,
            Ecosystem::Go => &self.go,
        }
    }

    fn eco_mut(&mut self, eco: Ecosystem) -> &mut EcoIndex {
        match eco {
            Ecosystem::Pypi => &mut self.pypi,
            Ecosystem::Npm => &mut self.npm,
            Ecosystem::Cargo => &mut self.cargo,
            Ecosystem::Go => &mut self.go,
        }
    }

    pub fn stats(&self) -> CorpusStats {
        CorpusStats {
            built_at: self.built_at.clone(),
            source: self.source.clone(),
            sha256_prefix: self.sha256_prefix.clone(),
            top_pypi: self.pypi.top_set.len(),
            top_npm: self.npm.top_set.len(),
            top_cargo: self.cargo.top_set.len(),
            top_go: self.go.top_set.len(),
            mal_total: self.pypi.malicious.len()
                + self.npm.malicious.len()
                + self.cargo.malicious.len()
                + self.go.malicious.len(),
            slop_total: self.pypi.slopsquats.len()
                + self.npm.slopsquats.len()
                + self.cargo.slopsquats.len()
                + self.go.slopsquats.len(),
        }
    }

    pub fn is_top_package(&self, eco: Ecosystem, normalized_name: &str) -> bool {
        self.eco(eco).top_set.contains(normalized_name)
    }

    pub fn lookup_malicious(&self, eco: Ecosystem, normalized_name: &str) -> Option<&str> {
        let bloom_key = format!("{}:{normalized_name}", eco.as_str());
        if !self.mal_bloom.might_contain(&bloom_key) {
            return None;
        }
        self.eco(eco)
            .malicious
            .get(normalized_name)
            .map(String::as_str)
    }

    pub fn lookup_slopsquat(&self, eco: Ecosystem, normalized_name: &str) -> Option<&str> {
        self.eco(eco)
            .slopsquats
            .get(normalized_name)
            .map(String::as_str)
    }

    /// Checks whether a non-top package is a close Damerau-Levenshtein typosquat
    /// of a high-impact package in the same ecosystem.
    pub fn find_typosquat(&self, eco: Ecosystem, normalized_name: &str) -> Option<(String, usize)> {
        let idx = self.eco(eco);
        if idx.top_set.contains(normalized_name) {
            return None;
        }
        let len = normalized_name.chars().count();
        if len < 5 {
            return None;
        }
        // Only run distance-1 BK-tree lookup for 5..7 char names to avoid
        // noisy coincidences on short English words, and distance-2 for >= 9
        // char names when sharing a 3-char prefix or suffix.
        let max_dist = if len >= 9 { 2 } else { 1 };
        let matches = idx.bktree().search(normalized_name, max_dist);
        for (candidate, dist) in matches {
            if dist == 0 {
                continue;
            }
            if dist == 1 {
                return Some((candidate, 1));
            }
            if dist == 2 && shares_affix(normalized_name, &candidate) {
                return Some((candidate, 2));
            }
        }
        None
    }
}

fn shares_affix(a: &str, b: &str) -> bool {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    if a_chars.len() < 4 || b_chars.len() < 4 {
        return false;
    }
    let prefix_match = a_chars[..3] == b_chars[..3];
    let suffix_match = a_chars[a_chars.len() - 3..] == b_chars[b_chars.len() - 3..];
    prefix_match || suffix_match
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_embedded_corpus_and_verifies_sha256() {
        let corpus = Corpus::load_default(None).expect("embedded corpus must load");
        let st = corpus.stats();
        assert!(st.top_pypi >= 1000, "expected >=1000 top PyPI packages");
        assert!(st.top_npm >= 1000, "expected >=1000 top npm packages");
        assert!(st.top_cargo >= 500, "expected >=500 top Cargo crates");
        assert!(st.mal_total >= 100, "expected real OSSF malicious entries");
        assert!(st.slop_total >= 50, "expected slopsquat watchlist entries");

        assert!(corpus.is_top_package(Ecosystem::Pypi, "requests"));
        assert!(corpus.is_top_package(Ecosystem::Npm, "semver"));
        assert!(corpus.is_top_package(Ecosystem::Cargo, "serde"));

        assert_eq!(
            corpus.lookup_slopsquat(Ecosystem::Pypi, "huggingface-cli"),
            Some("huggingface-hub")
        );

        let typo = corpus.find_typosquat(Ecosystem::Pypi, "reqeusts");
        assert_eq!(typo, Some(("requests".to_string(), 1)));
    }

    #[test]
    fn rejects_corrupted_corpus_bytes() {
        let mut bad = EMBEDDED_CORPUS.to_vec();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        assert!(Corpus::from_bytes(&bad, "corrupt".to_string()).is_err());
    }
}
