use std::collections::BTreeMap;

/// Computes the Optimal String Alignment (restricted Damerau-Levenshtein) edit
/// distance between two ASCII/UTF-8 package identifiers, counting adjacent
/// character transpositions (`reqeusts` -> `requests`) as distance 1.
pub fn damerau_levenshtein(a: &str, b: &str) -> usize {
    if a == b {
        return 0;
    }
    let s1: Vec<char> = a.chars().collect();
    let s2: Vec<char> = b.chars().collect();
    let n = s1.len();
    let m = s2.len();
    if n == 0 {
        return m;
    }
    if m == 0 {
        return n;
    }

    let mut prev2 = vec![0usize; m + 1];
    let mut prev1: Vec<usize> = (0..=m).collect();
    let mut curr = vec![0usize; m + 1];

    for i in 1..=n {
        curr[0] = i;
        for j in 1..=m {
            let cost = usize::from(s1[i - 1] != s2[j - 1]);
            let mut best = (prev1[j] + 1).min(curr[j - 1] + 1).min(prev1[j - 1] + cost);
            if i > 1 && j > 1 && s1[i - 1] == s2[j - 2] && s1[i - 2] == s2[j - 1] {
                best = best.min(prev2[j - 2] + 1);
            }
            curr[j] = best;
        }
        std::mem::swap(&mut prev2, &mut prev1);
        std::mem::swap(&mut prev1, &mut curr);
    }
    prev1[m]
}

#[derive(Debug, Clone)]
struct Node {
    term: String,
    children: BTreeMap<usize, usize>,
}

/// Burkhard-Keller metric tree for sublinear fuzzy typosquat queries.
#[derive(Debug, Clone, Default)]
pub struct BkTree {
    nodes: Vec<Node>,
}

impl BkTree {
    pub fn build<I, S>(terms: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut tree = Self::default();
        for t in terms {
            tree.insert(t.into());
        }
        tree
    }

    pub fn insert(&mut self, term: String) {
        if self.nodes.is_empty() {
            self.nodes.push(Node {
                term,
                children: BTreeMap::new(),
            });
            return;
        }

        let mut curr = 0usize;
        loop {
            let dist = damerau_levenshtein(&term, &self.nodes[curr].term);
            if dist == 0 {
                return;
            }
            if let Some(&next) = self.nodes[curr].children.get(&dist) {
                curr = next;
            } else {
                let new_idx = self.nodes.len();
                self.nodes[curr].children.insert(dist, new_idx);
                self.nodes.push(Node {
                    term,
                    children: BTreeMap::new(),
                });
                return;
            }
        }
    }

    /// Returns matching `(term, distance)` pairs within `max_dist`, sorted by
    /// ascending edit distance then lexicographically.
    pub fn search(&self, query: &str, max_dist: usize) -> Vec<(String, usize)> {
        let mut results = Vec::new();
        if self.nodes.is_empty() {
            return results;
        }
        let mut stack = vec![0usize];
        while let Some(idx) = stack.pop() {
            let node = &self.nodes[idx];
            let dist = damerau_levenshtein(query, &node.term);
            if dist <= max_dist {
                results.push((node.term.clone(), dist));
            }
            let lo = dist.saturating_sub(max_dist);
            let hi = dist.saturating_add(max_dist);
            for (&edge_dist, &child_idx) in node.children.range(lo..=hi) {
                if edge_dist >= lo && edge_dist <= hi {
                    stack.push(child_idx);
                }
            }
        }
        results.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
        results
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_transpositions_and_single_char_typos() {
        assert_eq!(damerau_levenshtein("reqeusts", "requests"), 1);
        assert_eq!(damerau_levenshtein("colourama", "colorama"), 1);
        assert_eq!(damerau_levenshtein("lodahs", "lodash"), 1);

        let tree = BkTree::build(["requests", "colorama", "lodash", "fastapi", "express"]);
        let m = tree.search("reqeusts", 1);
        assert_eq!(m, vec![("requests".to_string(), 1)]);

        let m2 = tree.search("colourama", 1);
        assert_eq!(m2, vec![("colorama".to_string(), 1)]);
    }
}
