//! (kuna `borlandcode`) Function starts and switch labels a Borland-linked PE32's
//! base-relocation table names.
//!
//! Borland C++ compiles without a frame pointer (`-k-`), so its functions open
//! with whatever registers they save (`push ebx; push esi; add esp,-N`), and most
//! of a C++ program is reached only through a vtable slot. Neither the prologue
//! patterns nor the call graph find those functions, and the image has no
//! exception table, so [`super::kuna_pereloccode`] abstains. Borland's linker
//! keeps the base relocations of an executable, and its layout makes them
//! decisive:
//!
//! - A relocated word in a non-executable section whose value lands in an
//!   executable one is a code pointer: a vtable slot, a secondary base's
//!   this-adjusting thunk (`add eax,-K; jmp`), or a startup record naming
//!   `WinMain`, `main` or a unit's static constructor. The one other thing Borland
//!   puts in the code segment and points at from data is a type descriptor (the
//!   runtime's `tpid`), recognized by its header and left out.
//! - Borland places a switch's address table in the code segment after the
//!   function. No instruction carries two relocated operands four bytes apart, so
//!   a run of two or more adjacent relocated words inside an executable section
//!   is a table, and its targets are labels of the function that dispatches
//!   through it.

use super::kuna_pereloccode::relocated_sites;
use crate::pass::{AnalysisCtx, AnalysisOutput, AnalysisPass, Phase};
use object::read::pe::PeFile32;
use object::read::{Object, ObjectSection};
use std::collections::{BTreeMap, BTreeSet};

/// The `borlandcode` entry pass: the relocated code pointers of a Borland-linked
/// PE32. Computed at load, committed only under `--option borlandcode on`.
pub struct BorlandCodePass;

impl AnalysisPass for BorlandCodePass {
    fn phase(&self) -> Phase {
        Phase::P1
    }

    fn id(&self) -> &'static str {
        "borlandcode"
    }

    fn run(&self, ctx: &AnalysisCtx) -> AnalysisOutput {
        AnalysisOutput { entries: code_pointers(ctx.bytes), ..AnalysisOutput::default() }
    }
}

/// A Borland-linked PE32 as the readers here see it: every section's bytes and
/// whether it is executable, and every relocated word by the address it sits at.
pub(crate) struct BorlandImage<'a> {
    pub sections: Vec<(u64, u64, &'a [u8], bool)>,
    pub relocated: BTreeMap<u64, u64>,
}

impl<'a> BorlandImage<'a> {
    /// `None` unless `bytes` is a PE32 Borland's linker built.
    pub(crate) fn read(bytes: &'a [u8]) -> Option<Self> {
        if !crate::loader::kuna_borlandpe::is_borland_pe(bytes) {
            return None;
        }
        let pe = PeFile32::parse(bytes).ok()?;
        let base = pe.relative_address_base();
        let sections = pe
            .sections()
            .filter_map(|s| Some((s.address(), s.address() + s.size(), s.data().ok()?, s.kind() == object::SectionKind::Text)))
            .collect();
        let mut relocated = BTreeMap::new();
        relocated_sites(&pe, bytes, 4, |site, value| {
            relocated.insert(base.wrapping_add(site), value);
        });
        Some(BorlandImage { sections, relocated })
    }

    /// The section holding `va`, as `(start, bytes, executable)`.
    pub(crate) fn section(&self, va: u64) -> Option<(u64, &'a [u8], bool)> {
        self.sections.iter().find(|s| va >= s.0 && va < s.1).map(|s| (s.0, s.2, s.3))
    }

    pub(crate) fn is_code(&self, va: u64) -> bool {
        self.section(va).is_some_and(|s| s.2)
    }

    /// The bytes from `va` to the end of its section.
    pub(crate) fn bytes_at(&self, va: u64) -> Option<&'a [u8]> {
        let (lo, data, _) = self.section(va)?;
        data.get((va - lo) as usize..)
    }

    pub(crate) fn word(&self, va: u64) -> Option<u32> {
        self.bytes_at(va)?.get(..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// Whether a type descriptor starts at `va`.
    pub(crate) fn is_type_descriptor(&self, va: u64) -> bool {
        self.section(va).is_some_and(|(lo, data, code)| code && is_type_descriptor(data, (va - lo) as usize))
    }
}

/// The executable sections of a PE32, as `[start, end)` with their bytes.
fn exec_sections<'a>(pe: &PeFile32<'a>) -> Vec<(u64, u64, &'a [u8])> {
    pe.sections()
        .filter(|s| s.kind() == object::SectionKind::Text)
        .filter_map(|s| Some((s.address(), s.address() + s.size(), s.data().ok()?)))
        .collect()
}

/// The code pointers of a Borland-linked PE32, sorted; empty on any other image.
pub fn code_pointers(bytes: &[u8]) -> Vec<u64> {
    if !crate::loader::kuna_borlandpe::is_borland_pe(bytes) {
        return Vec::new();
    }
    let Ok(pe) = PeFile32::parse(bytes) else { return Vec::new() };
    let base = pe.relative_address_base();
    let execs = exec_sections(&pe);
    let exec_at = |va: u64| execs.iter().find(|&&(lo, hi, _)| va >= lo && va < hi);
    let mut out = BTreeSet::new();
    relocated_sites(&pe, bytes, 4, |site, value| {
        if exec_at(base.wrapping_add(site)).is_some() {
            return;
        }
        if let Some(&(lo, _, data)) = exec_at(value) {
            if !is_type_descriptor(data, (value - lo) as usize) {
                out.insert(value);
            }
        }
    });
    out.into_iter().collect()
}

/// The switch case labels of a Borland-linked PE32; empty on any other image.
pub fn case_labels(bytes: &[u8]) -> BTreeSet<u64> {
    let mut labels = BTreeSet::new();
    if !crate::loader::kuna_borlandpe::is_borland_pe(bytes) {
        return labels;
    }
    let Ok(pe) = PeFile32::parse(bytes) else { return labels };
    let base = pe.relative_address_base();
    let execs = exec_sections(&pe);
    let in_exec = |va: u64| execs.iter().any(|&(lo, hi, _)| va >= lo && va < hi);
    let mut slots: BTreeMap<u64, u64> = BTreeMap::new();
    relocated_sites(&pe, bytes, 4, |site, value| {
        let site = base.wrapping_add(site);
        if in_exec(site) && in_exec(value) {
            slots.insert(site, value);
        }
    });
    for (&site, &value) in &slots {
        if slots.contains_key(&(site + 4)) || site.checked_sub(4).is_some_and(|prev| slots.contains_key(&prev)) {
            labels.insert(value);
        }
    }
    labels
}

/// Whether `data[at..]` is a Borland type descriptor: an object size under 16 MiB,
/// a one-byte `tpMask`, and a `tpName` offset past the fixed header that lands on a
/// NUL-terminated printable name.
fn is_type_descriptor(data: &[u8], at: usize) -> bool {
    let Some(header) = data.get(at..at + 8) else {
        return false;
    };
    let size = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let mask = u16::from_le_bytes([header[4], header[5]]);
    let name = u16::from_le_bytes([header[6], header[7]]) as usize;
    if size >= 1 << 24 || mask > 0xff || !(8..=0x200).contains(&name) {
        return false;
    }
    let Some(text) = data.get(at + name..) else {
        return false;
    };
    let len = text.iter().take(256).position(|&c| c == 0).unwrap_or(0);
    len > 0 && text[..len].iter().all(|c| (0x20..0x7f).contains(c)) && !text[0].is_ascii_digit()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(size: u32, mask: u16, name_at: u16, name: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&size.to_le_bytes());
        d.extend_from_slice(&mask.to_le_bytes());
        d.extend_from_slice(&name_at.to_le_bytes());
        d.resize(name_at as usize, 0);
        d.extend_from_slice(name);
        d
    }

    #[test]
    fn a_type_descriptor_has_a_small_size_a_byte_mask_and_a_name() {
        assert!(is_type_descriptor(&record(0x1ac, 3, 0x30, b"Vector<Route::Stop>\0"), 0));
        assert!(is_type_descriptor(&record(0x0c, 3, 0x30, b"Player *\0"), 0));
        assert!(!is_type_descriptor(&record(0x2c0_6853, 0, 0x30, b"x\0"), 0));
        assert!(!is_type_descriptor(&record(0x1ac, 0x808b, 0x30, b"x\0"), 0));
        assert!(!is_type_descriptor(&record(0x1ac, 3, 4, b"x\0"), 0));
        assert!(!is_type_descriptor(&record(0x1ac, 3, 0x30, b"\x8b\xd8\0"), 0));
        assert!(!is_type_descriptor(&record(0x1ac, 3, 0x30, b"9lives\0"), 0));
        assert!(!is_type_descriptor(&record(0x1ac, 3, 0x30, b"unterminated"), 0));
    }

    fn fixture() -> Vec<u8> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/borlandcode_bcc32.exe");
        std::fs::read(path).expect("borlandcode fixture")
    }

    #[test]
    fn vtable_slots_are_code_pointers_and_descriptors_are_not() {
        let pointers = code_pointers(&fixture());
        for method in [0x401328, 0x40133c, 0x40138c, 0x40139c, 0x4013a4] {
            assert!(pointers.contains(&method), "{method:#x} missing from {pointers:x?}");
        }
        let image = fixture();
        let pe = PeFile32::parse(image.as_slice()).unwrap();
        for (lo, _, data) in exec_sections(&pe) {
            for &p in &pointers {
                if let Some(at) = p.checked_sub(lo).filter(|&at| (at as usize) < data.len()) {
                    assert!(!is_type_descriptor(data, at as usize), "{p:#x} is a type descriptor");
                }
            }
        }
    }

    #[test]
    fn a_relocated_switch_table_names_its_case_labels() {
        let labels: Vec<u64> = case_labels(&fixture()).into_iter().filter(|&l| (0x401108..0x40118c).contains(&l)).collect();
        assert_eq!(labels, [0x40111a, 0x40113a, 0x401140, 0x401147, 0x40114e, 0x40115e, 0x40116b, 0x401174, 0x40117d]);
    }

    #[test]
    fn other_images_yield_nothing() {
        assert!(code_pointers(b"MZ").is_empty());
        assert!(case_labels(&[]).is_empty());
    }
}
