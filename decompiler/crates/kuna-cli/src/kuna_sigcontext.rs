//! (kuna) `kuna signatures --context N`: each function's call edges and a second
//! feature vector built from the functions around it.
//!
//! BSim's own vector sees a call only as a call: `f` calling `strlen` and `f`
//! calling `decrypt` differ by nothing. The context vector adds what is at the
//! other end of each edge, keyed by what that function computes rather than where
//! it sits, so it survives a rebuild that moves everything. A function's digest
//! is a hash of its own BSim vector; an import, whose veneer hashes like every
//! other veneer, is its name. Round `k` hashes each neighbour's round `k - 1`
//! digest with the edge's direction (callee or caller), its kind (call, jump,
//! data) and `k`, and folds the result into the function's round `k` digest
//! (the Weisfeiler-Lehman refinement), so `--context 2` reaches two hops; each
//! round is its own vector. The base `features` are left exactly BSim's.
//!
//! Edges are [`CallGraph::callees_of`] and its reverse over every inventory
//! function, the same edges `decompile-graph` writes. An import's digest never
//! changes with its callers, and the walk does not continue through it.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use kuna_analysis::listing::xrefs::XrefKind;
use kuna_console::engine::ConsoleProgram;

use crate::callgraph::CallGraph;

pub(crate) const MAX_HOPS: usize = 2;

const UNSIGNED: u32 = 0x6b5f_0001;

pub(crate) struct Edge {
    pub(crate) address: u64,
    pub(crate) kind: XrefKind,
}

pub(crate) struct Neighbourhood {
    callees: BTreeMap<u64, Vec<Edge>>,
    callers: BTreeMap<u64, Vec<Edge>>,
    imports: BTreeMap<u64, String>,
}

impl Neighbourhood {
    /// Every inventory function's callees and callers, and the import each
    /// import slot or veneer stands for.
    pub(crate) fn build(
        prog: &ConsoleProgram,
        graph: &CallGraph,
        names: &BTreeMap<u64, String>,
    ) -> Neighbourhood {
        let mut callees: BTreeMap<u64, Vec<Edge>> = BTreeMap::new();
        let mut callers: BTreeMap<u64, Vec<Edge>> = BTreeMap::new();
        let mut imports = BTreeMap::new();
        for &(entry, _) in graph.entry_extents() {
            let slot = if prog.is_import_slot(entry) {
                Some(entry)
            } else {
                graph.veneer_slot(entry).filter(|&s| prog.is_import_slot(s))
            };
            if let Some(slot) = slot {
                let name = names
                    .get(&slot)
                    .or_else(|| names.get(&entry))
                    .cloned()
                    .unwrap_or_default();
                imports.insert(entry, name);
            }
        }
        for &(entry, _) in graph.entry_extents() {
            if imports.contains_key(&entry) {
                continue;
            }
            let out = graph.callees_of(entry);
            for &(callee, kind) in &out {
                callers.entry(callee).or_default().push(Edge {
                    address: entry,
                    kind,
                });
            }
            callees.insert(
                entry,
                out.into_iter()
                    .map(|(address, kind)| Edge { address, kind })
                    .collect(),
            );
        }
        Neighbourhood {
            callees,
            callers,
            imports,
        }
    }

    pub(crate) fn callees(&self, f: u64) -> &[Edge] {
        self.callees.get(&f).map_or(&[], Vec::as_slice)
    }

    pub(crate) fn callers(&self, f: u64) -> &[Edge] {
        self.callers.get(&f).map_or(&[], Vec::as_slice)
    }

    /// The import `f` is, when it is one.
    pub(crate) fn import(&self, f: u64) -> Option<&str> {
        self.imports.get(&f).map(String::as_str)
    }

    fn neighbours(&self, f: u64) -> impl Iterator<Item = (u32, &Edge)> {
        let edges: (&[Edge], &[Edge]) = if self.imports.contains_key(&f) {
            (&[], &[])
        } else {
            (self.callees(f), self.callers(f))
        };
        edges
            .0
            .iter()
            .map(|e| (0, e))
            .chain(edges.1.iter().map(|e| (1, e)))
    }

    /// Every function within `hops` edges of `targets`, with its distance.
    pub(crate) fn within(&self, targets: &[u64], hops: usize) -> BTreeMap<u64, usize> {
        let mut dist: BTreeMap<u64, usize> = targets.iter().map(|&t| (t, 0)).collect();
        let mut queue: VecDeque<u64> = targets.iter().copied().collect();
        while let Some(f) = queue.pop_front() {
            let d = dist[&f];
            if d == hops {
                continue;
            }
            for (_, e) in self.neighbours(f) {
                if !dist.contains_key(&e.address) {
                    dist.insert(e.address, d + 1);
                    queue.push_back(e.address);
                }
            }
        }
        dist
    }

    /// Each target's context vectors, one per round, as sorted `(hash, count)`
    /// pairs. `vectors` holds the BSim vector of every function in `dist` that
    /// signed.
    pub(crate) fn context(
        &self,
        dist: &BTreeMap<u64, usize>,
        vectors: &BTreeMap<u64, Vec<(u32, u32)>>,
        hops: usize,
    ) -> BTreeMap<u64, Vec<Vec<(u32, u32)>>> {
        let mut digest: BTreeMap<u64, u32> = dist
            .keys()
            .map(|&f| {
                let d = match (self.import(f), vectors.get(&f)) {
                    (Some(name), _) => fold(fnv(fnv(0, b"import:"), name.as_bytes())),
                    (None, Some(v)) => vector_digest(v),
                    (None, None) => UNSIGNED,
                };
                (f, d)
            })
            .collect();
        let mut out: BTreeMap<u64, Vec<BTreeMap<u32, u32>>> = BTreeMap::new();
        for round in 1..=hops {
            let mut next = digest.clone();
            for (&f, _) in dist.iter().filter(|(_, &d)| d + round <= hops) {
                if self.import(f).is_some() {
                    continue;
                }
                let mut features: Vec<u32> = self
                    .neighbours(f)
                    .filter_map(|(dir, e)| {
                        digest
                            .get(&e.address)
                            .map(|&d| mix(tag(round, dir, e.kind), d))
                    })
                    .collect();
                features.sort_unstable();
                if dist[&f] == 0 {
                    let rounds = out.entry(f).or_insert_with(|| vec![BTreeMap::new(); hops]);
                    let bag = &mut rounds[round - 1];
                    for &h in &features {
                        *bag.entry(h).or_default() += 1;
                    }
                }
                let mut h = fnv(0, &digest[&f].to_le_bytes());
                for x in &features {
                    h = fnv(h, &x.to_le_bytes());
                }
                next.insert(f, fold(h));
            }
            digest = next;
        }
        dist.iter()
            .filter(|(_, &d)| d == 0)
            .map(|(&f, _)| {
                let rounds = out
                    .remove(&f)
                    .unwrap_or_else(|| vec![BTreeMap::new(); hops]);
                (
                    f,
                    rounds
                        .into_iter()
                        .map(|b| b.into_iter().collect())
                        .collect(),
                )
            })
            .collect()
    }
}

/// The functions in `dist` that need a BSim vector: those that are not imports.
pub(crate) fn to_sign(n: &Neighbourhood, dist: &BTreeMap<u64, usize>) -> BTreeSet<u64> {
    dist.keys()
        .copied()
        .filter(|&f| n.import(f).is_none())
        .collect()
}

fn tag(round: usize, dir: u32, kind: XrefKind) -> u32 {
    let kind = match kind {
        XrefKind::Call => 0,
        XrefKind::Jump => 1,
        _ => 2,
    };
    0x5c00 + (round as u32) * 8 + dir * 4 + kind
}

fn vector_digest(v: &[(u32, u32)]) -> u32 {
    let mut h = fnv(0, b"bsim:");
    for (hash, count) in v {
        h = fnv(h, &hash.to_le_bytes());
        h = fnv(h, &count.to_le_bytes());
    }
    fold(h)
}

fn fnv(seed: u64, bytes: &[u8]) -> u64 {
    let mut h = if seed == 0 {
        0xcbf2_9ce4_8422_2325
    } else {
        seed
    };
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn fold(h: u64) -> u32 {
    (h ^ (h >> 32)) as u32
}

fn mix(tag: u32, value: u32) -> u32 {
    let mut h = value ^ tag.wrapping_mul(0x9e37_79b1);
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^ (h >> 16)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(edges: &[(u64, u64)], imports: &[(u64, &str)]) -> Neighbourhood {
        let mut n = Neighbourhood {
            callees: BTreeMap::new(),
            callers: BTreeMap::new(),
            imports: BTreeMap::new(),
        };
        for &(from, to) in edges {
            n.callees.entry(from).or_default().push(Edge {
                address: to,
                kind: XrefKind::Call,
            });
            n.callers.entry(to).or_default().push(Edge {
                address: from,
                kind: XrefKind::Call,
            });
        }
        n.imports = imports.iter().map(|&(a, s)| (a, s.to_string())).collect();
        n
    }

    #[test]
    fn context_follows_what_callees_compute_not_where_they_are() {
        // 0x10 and 0x20 are one body; 0x10 calls 0x100, 0x20 calls 0x200, and
        // 0x30 (the same body again) calls 0x300, a copy of 0x100 elsewhere.
        let n = graph(
            &[
                (0x10, 0x100),
                (0x20, 0x200),
                (0x30, 0x300),
                (0x40, 0x400),
                (0x50, 0x500),
            ],
            &[(0x400, "lstrlenA"), (0x500, "MessageBoxA")],
        );
        let vectors: BTreeMap<u64, Vec<(u32, u32)>> = [
            (0x10, vec![(1, 1)]),
            (0x20, vec![(1, 1)]),
            (0x30, vec![(1, 1)]),
            (0x40, vec![(1, 1)]),
            (0x50, vec![(1, 1)]),
            (0x100, vec![(7, 2)]),
            (0x200, vec![(9, 2)]),
            (0x300, vec![(7, 2)]),
            (0x400, vec![(5, 1)]),
            (0x500, vec![(5, 1)]),
        ]
        .into_iter()
        .collect();
        for hops in 1..=MAX_HOPS {
            let dist = n.within(&[0x10, 0x20, 0x30, 0x40, 0x50], hops);
            let ctx = n.context(&dist, &vectors, hops);
            assert_ne!(ctx[&0x10], ctx[&0x20], "different callees");
            assert_eq!(
                ctx[&0x10], ctx[&0x30],
                "same callee body at another address"
            );
            assert_ne!(ctx[&0x40], ctx[&0x50], "imports are told apart by name");
            assert_eq!(ctx[&0x10].len(), hops);
            assert!(ctx[&0x10]
                .iter()
                .all(|round| round.iter().map(|(_, c)| c).sum::<u32>() == 1));
        }
        assert!(
            !n.within(&[0x40], 2).contains_key(&0x50),
            "the walk stops at an import"
        );
    }

    #[test]
    fn digests_separate_direction_kind_and_round() {
        let d = vector_digest(&[(1, 2), (3, 1)]);
        assert_ne!(d, vector_digest(&[(1, 2), (3, 2)]));
        let tags: BTreeSet<u32> = (1..=MAX_HOPS)
            .flat_map(|r| {
                (0..2).flat_map(move |dir| {
                    [XrefKind::Call, XrefKind::Jump, XrefKind::Data].map(|k| tag(r, dir, k))
                })
            })
            .collect();
        assert_eq!(tags.len(), MAX_HOPS * 6);
        let mixed: BTreeSet<u32> = tags.iter().map(|&t| mix(t, d)).collect();
        assert_eq!(mixed.len(), tags.len());
    }
}
