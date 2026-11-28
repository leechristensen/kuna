//! (kuna `borlandrtti`) Class names, vtables, virtual methods and destructors from
//! the type descriptors Borland C++ emits for run-time type information.
//!
//! Borland's compiler writes one descriptor per class whose `dynamic_cast` or
//! `typeid` the program may need, and one per pointer type it throws or casts. The
//! runtime calls the record `tpid`, it lives in the code segment between
//! functions, and stripping does not touch it:
//!
//! ```text
//! +0x00 u32 tpSize        sizeof the type
//! +0x04 u16 tpMask        3 = struct/class
//! +0x06 u16 tpName        offset of the inline NUL-terminated name (0x20 or 0x30)
//! +0x08 u32 tpcVptrOffs   offset of the vptr in the object, 0xffffffff if none
//! +0x0c u32 tpcFlags
//! +0x10 u16 tpcBaseList   offset of the base table: (tpid*, offset, flags) x N, 0-ended
//! +0x12 u16 tpcVbasList
//! +0x20 ..                destructor counts, then (0x30 form only)
//! +0x28 u32 tpcDtorAddr   the destructor
//! +0x2e u16 tpcDtMembers  offset of the destructible-member table: (tpid*, offset) x N, 0-ended
//! ```
//!
//! A class's vtable sits in `.data` behind three words, `[tpid*, 0, 0]`, and its
//! slots run until the first word that is not a relocated code pointer. A second
//! base with virtual methods follows as `[offset of the base subobject, distance
//! back to the first table's first slot]` and its own slots, which are
//! `add eax,-K; jmp` thunks into the class's overrides.
//!
//! Every word this walk trusts as a pointer is one the base-relocation table
//! lists, so the pass reads only a Borland-linked PE32 that kept its relocations
//! (`entry::kuna_borlandcode::BorlandImage`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::entry::kuna_borlandcode::BorlandImage;
use crate::pass::{AnalysisCtx, AnalysisOutput, AnalysisPass, Phase, SymFact, SymKind};

const TM_CLASS: u16 = 3;
const MAX_TABLE: usize = 256;
const MAX_SLOTS: usize = 1024;

/// One parsed type descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub addr: u64,
    pub name: String,
    pub size: u32,
    /// A class or struct, rather than a pointer or other type.
    pub class: bool,
    pub polymorphic: bool,
    /// Direct bases as `(descriptor, offset of the base subobject)`.
    pub bases: Vec<(u64, u32)>,
    pub destructor: Option<u64>,
    /// One past the record's last byte: its name and both tables.
    pub end: u64,
}

/// One vtable: the primary one of a class (`base_offset` 0) or a second base's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Vtable {
    pub class: u64,
    /// The first word of its prefix.
    pub header: u64,
    pub first_slot: u64,
    pub base_offset: u32,
    pub slots: Vec<u64>,
}

/// The `borlandrtti` pass. Computed at load, committed under `--option borlandrtti`.
pub struct BorlandRttiPass;

impl AnalysisPass for BorlandRttiPass {
    fn phase(&self) -> Phase {
        Phase::P1
    }

    fn id(&self) -> &'static str {
        "borlandrtti"
    }

    fn run(&self, ctx: &AnalysisCtx) -> AnalysisOutput {
        let mut out = AnalysisOutput::default();
        if let Some(img) = BorlandImage::read(ctx.bytes) {
            let descriptors = descriptors(&img);
            let vtables = vtables(&img, &descriptors);
            emit(&descriptors, &vtables, &mut out);
        }
        out
    }
}

fn half(b: &[u8], at: usize) -> Option<u16> {
    b.get(at..at + 2).map(|w| u16::from_le_bytes([w[0], w[1]]))
}

fn word(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at + 4).map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]]))
}

fn align4(n: u64) -> u64 {
    (n + 3) & !3
}

/// Parse the descriptor at `addr`; `None` unless it has a descriptor's shape.
pub fn parse(img: &BorlandImage, addr: u64) -> Option<Descriptor> {
    if !img.is_type_descriptor(addr) {
        return None;
    }
    let b = img.bytes_at(addr)?;
    let size = word(b, 0)?;
    let mask = half(b, 4)?;
    let name_at = half(b, 6)? as usize;
    let name_len = b.get(name_at..)?.iter().position(|&c| c == 0)?;
    let name = String::from_utf8_lossy(&b[name_at..name_at + name_len]).into_owned();
    let mut end = align4((name_at + name_len + 1) as u64);
    let class = mask & TM_CLASS != 0 && name_at >= 0x20;
    let mut d = Descriptor { addr, name, size, class, polymorphic: false, bases: Vec::new(), destructor: None, end: 0 };
    if class {
        d.polymorphic = word(b, 8)? != u32::MAX;
        let list = half(b, 0x10)? as usize;
        if list != 0 {
            let mut at = list;
            for _ in 0..MAX_TABLE {
                let base = word(b, at)?;
                if base == 0 {
                    break;
                }
                d.bases.push((u64::from(base), word(b, at + 4)?));
                at += 12;
            }
            end = end.max((at + 4) as u64);
        }
        if name_at == 0x30 {
            d.destructor = word(b, 0x28).filter(|&a| a != 0 && img.is_code(u64::from(a))).map(u64::from);
            let members = half(b, 0x2e)? as usize;
            if members != 0 {
                let mut at = members;
                for _ in 0..MAX_TABLE {
                    if word(b, at)? == 0 {
                        break;
                    }
                    at += 8;
                }
                end = end.max((at + 4) as u64);
            }
        }
    }
    d.end = addr + end;
    Some(d)
}

/// Every descriptor a relocated word names, and every base those name in turn.
pub fn descriptors(img: &BorlandImage) -> BTreeMap<u64, Descriptor> {
    let mut found = BTreeMap::new();
    let mut work: Vec<u64> = img.relocated.values().copied().filter(|&v| img.is_code(v)).collect();
    work.sort_unstable();
    work.dedup();
    while let Some(addr) = work.pop() {
        if found.contains_key(&addr) {
            continue;
        }
        if let Some(d) = parse(img, addr) {
            work.extend(d.bases.iter().map(|&(b, _)| b));
            found.insert(addr, d);
        }
    }
    found
}

/// The relocated code pointers from `at` on, stopping at the first word that is
/// not one or that names a descriptor.
fn slots_from(img: &BorlandImage, mut at: u64, descriptors: &BTreeMap<u64, Descriptor>) -> Vec<u64> {
    let mut slots = Vec::new();
    while slots.len() < MAX_SLOTS {
        match img.relocated.get(&at) {
            Some(&v) if img.is_code(v) && !descriptors.contains_key(&v) => slots.push(v),
            _ => break,
        }
        at += 4;
    }
    slots
}

/// Every vtable: a `[tpid*, 0, 0]` prefix outside the code naming a polymorphic
/// class, its slots, and the second-base tables that follow them.
pub fn vtables(img: &BorlandImage, descriptors: &BTreeMap<u64, Descriptor>) -> Vec<Vtable> {
    let mut out = Vec::new();
    for (&header, &target) in &img.relocated {
        let Some(d) = descriptors.get(&target).filter(|d| d.class && d.polymorphic) else {
            continue;
        };
        let unrelocated_zero = |va: u64| img.word(va) == Some(0) && !img.relocated.contains_key(&va);
        if img.is_code(header) || !unrelocated_zero(header + 4) || !unrelocated_zero(header + 8) {
            continue;
        }
        let first_slot = header + 12;
        let slots = slots_from(img, first_slot, descriptors);
        if slots.is_empty() {
            continue;
        }
        let mut at = first_slot + 4 * slots.len() as u64;
        out.push(Vtable { class: d.addr, header, first_slot, base_offset: 0, slots });
        while let (Some(offset), Some(back)) = (img.word(at), img.word(at + 4)) {
            if img.relocated.contains_key(&at)
                || offset == 0
                || offset >= d.size
                || u64::from(back) != at + 8 - first_slot
            {
                break;
            }
            let slots = slots_from(img, at + 8, descriptors);
            if slots.is_empty() {
                break;
            }
            let next = at + 8 + 4 * slots.len() as u64;
            out.push(Vtable { class: d.addr, header: at, first_slot: at + 8, base_offset: offset, slots });
            at = next;
        }
    }
    out
}

/// The innermost name of a class, without template arguments, for its destructor:
/// `Store::Inventory` -> `Inventory`, `Vector<Foo>` -> `Vector`.
fn leaf(class: &str) -> &str {
    let mut depth = 0i32;
    let mut start = 0;
    let bytes = class.as_bytes();
    for (i, &c) in bytes.iter().enumerate() {
        match c {
            b'<' => depth += 1,
            b'>' => depth -= 1,
            b':' if depth == 0 && bytes.get(i + 1) == Some(&b':') => start = i + 2,
            _ => {}
        }
    }
    let tail = &class[start.min(class.len())..];
    tail.split('<').next().unwrap_or(tail)
}

fn ident_leaf(class: &str) -> String {
    kuna_decomp::kuna_symbolnamechars::sanitize_ident_chain(leaf(class))
}

fn ancestors(addr: u64, descriptors: &BTreeMap<u64, Descriptor>) -> BTreeSet<u64> {
    let mut seen = BTreeSet::new();
    let mut work = vec![addr];
    while let Some(cur) = work.pop() {
        for &(base, _) in descriptors.get(&cur).map(|d| d.bases.as_slice()).unwrap_or_default() {
            if seen.insert(base) {
                work.push(base);
            }
        }
    }
    seen
}

/// The name of the base a second table serves, from the class's base list.
fn table_suffix(d: &Descriptor, table: &Vtable, descriptors: &BTreeMap<u64, Descriptor>) -> String {
    if table.base_offset == 0 {
        return "vtable".to_string();
    }
    match d.bases.iter().find(|&&(_, off)| off == table.base_offset).and_then(|(b, _)| descriptors.get(b)) {
        Some(base) => format!("vtable_for_{}", ident_leaf(&base.name)),
        None => format!("vtable_at_{:x}", table.base_offset),
    }
}

/// The facts: descriptor and vtable labels, one name per virtual method credited
/// to the most basic class whose table holds it, the destructors, and every
/// descriptor and vtable as read-only data.
pub fn emit(descriptors: &BTreeMap<u64, Descriptor>, vtables: &[Vtable], out: &mut AnalysisOutput) {
    let ident = |d: &Descriptor| kuna_decomp::kuna_symbolnamechars::sanitize_ident_chain(&d.name);
    for d in descriptors.values() {
        out.readonly.push((d.addr, d.end));
        if d.class {
            out.symbols.push(SymFact { addr: d.addr, name: format!("{}_typeinfo", ident(d)), kind: SymKind::Data });
        }
    }
    let mut claims: HashMap<u64, Vec<(u64, String, usize)>> = HashMap::new();
    for t in vtables {
        let Some(d) = descriptors.get(&t.class) else { continue };
        let suffix = table_suffix(d, t, descriptors);
        out.symbols.push(SymFact { addr: t.header, name: format!("{}_{suffix}", ident(d)), kind: SymKind::Data });
        out.symbols.push(SymFact {
            addr: t.first_slot,
            name: format!("{}_{}", ident(d), suffix.replacen("vtable", "vptr", 1)),
            kind: SymKind::Data,
        });
        out.readonly.push((t.header, t.first_slot + 4 * t.slots.len() as u64));
        let stem = suffix.replacen("vtable", "vfunc", 1);
        for (i, &slot) in t.slots.iter().enumerate() {
            claims.entry(slot).or_default().push((t.class, stem.clone(), i));
        }
    }
    let lineage: HashMap<u64, BTreeSet<u64>> =
        descriptors.keys().map(|&a| (a, ancestors(a, descriptors))).collect();
    let destructors: BTreeMap<u64, String> = descriptors
        .values()
        .filter(|d| d.class)
        .filter_map(|d| Some((d.destructor?, format!("{}::~{}", ident(d), ident_leaf(&d.name)))))
        .collect();
    let mut methods: BTreeMap<u64, String> = BTreeMap::new();
    for (target, mut cs) in claims {
        if destructors.contains_key(&target) {
            continue;
        }
        cs.sort();
        cs.dedup();
        let best = cs.iter().find(|(class, ..)| {
            cs.iter().all(|(other, ..)| other == class || lineage.get(other).is_some_and(|a| a.contains(class)))
        });
        if let Some((class, stem, i)) = best {
            methods.insert(target, format!("{}::{stem}_{i}", ident(&descriptors[class])));
        }
    }
    for (addr, name) in destructors.into_iter().chain(methods) {
        out.symbols.push(SymFact { addr, name, kind: SymKind::Function });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Vec<u8> {
        std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/borlandcode_bcc32.exe")).unwrap()
    }

    #[test]
    fn leaf_drops_scope_and_template_arguments() {
        assert_eq!(leaf("Square"), "Square");
        assert_eq!(leaf("Store::Inventory"), "Inventory");
        assert_eq!(leaf("Vector<Route::Stop>"), "Vector");
        assert_eq!(leaf("ns::Map<a::B,c::D>"), "Map");
    }

    #[test]
    fn the_fixture_classes_their_bases_and_vtables() {
        let bytes = fixture();
        let img = BorlandImage::read(&bytes).unwrap();
        let ds = descriptors(&img);
        let named = |n: &str| ds.values().find(|d| d.name == n).unwrap_or_else(|| panic!("{n} missing"));
        let (shape, named_, square, tri) = (named("Shape"), named("Named"), named("Square"), named("Tri"));
        assert_eq!((square.size, square.bases.clone()), (12, vec![(shape.addr, 0), (named_.addr, 4)]));
        assert_eq!(tri.bases, vec![(shape.addr, 0)]);
        let vt = vtables(&img, &ds);
        let of = |d: &Descriptor| vt.iter().filter(|t| t.class == d.addr).cloned().collect::<Vec<_>>();
        assert_eq!(of(tri)[0].slots, [0x401328, 0x40133c]);
        let sq = of(square);
        assert_eq!(sq.len(), 2);
        assert_eq!((sq[0].first_slot, sq[0].slots.clone()), (0x40b14c, vec![0x40138c, 0x40139c, 0x4013a4]));
        assert_eq!((sq[1].base_offset, sq[1].slots.clone()), (4, vec![0x4013ac]));

        let mut out = AnalysisOutput::default();
        emit(&ds, &vt, &mut out);
        let name_at = |a: u64| out.symbols.iter().find(|s| s.addr == a).map(|s| s.name.as_str());
        assert_eq!(name_at(0x401328), Some("Tri::vfunc_0"));
        assert_eq!(name_at(0x40138c), Some("Square::vfunc_0"));
        assert_eq!(name_at(0x4013ac), Some("Square::vfunc_for_Named_0"));
        assert_eq!(name_at(0x40b14c), Some("Square_vptr"));
        assert_eq!(name_at(square.addr), Some("Square_typeinfo"));
        assert!(out.readonly.contains(&(square.addr, square.end)));
    }

    #[test]
    fn a_shared_stub_no_single_lineage_claims_keeps_no_name() {
        let bytes = fixture();
        let img = BorlandImage::read(&bytes).unwrap();
        let ds = descriptors(&img);
        let vt = vtables(&img, &ds);
        let mut out = AnalysisOutput::default();
        emit(&ds, &vt, &mut out);
        assert!(!out.symbols.iter().any(|s| s.addr == 0x4096e4), "the pure-virtual stub is named");
    }
}
