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

/// The relocated words of a Borland-linked PE32 that sit in an executable
/// section and name an address in one, by site; `None` on any other image.
fn code_slots(bytes: &[u8]) -> Option<BTreeMap<u64, u64>> {
    if !crate::loader::kuna_borlandpe::is_borland_pe(bytes) {
        return None;
    }
    let pe = PeFile32::parse(bytes).ok()?;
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
    Some(slots)
}

/// Whether the relocated word at `site` is one of a run of two or more: a table.
fn in_table(slots: &BTreeMap<u64, u64>, site: u64) -> bool {
    slots.contains_key(&(site + 4)) || site.checked_sub(4).is_some_and(|prev| slots.contains_key(&prev))
}

/// The switch case labels of a Borland-linked PE32; empty on any other image.
pub fn case_labels(bytes: &[u8]) -> BTreeSet<u64> {
    let Some(slots) = code_slots(bytes) else { return BTreeSet::new() };
    slots.iter().filter(|&(&site, _)| in_table(&slots, site)).map(|(_, &value)| value).collect()
}

/// The data a Borland-linked PE32 keeps in its code segment: switch tables,
/// which follow the indirect jump that dispatches through them, and the
/// constants a function reads through a relocated memory operand (its float
/// and double pool, after its last instruction and up to the next multiple of
/// 4, where the following function starts).
///
/// A relocated word inside an instruction names code when it is an immediate
/// (`push offset f`) and data when it is the displacement of a memory operand
/// (`fld double ptr [0x4011f4]`), as wide as the operand reads. The tables
/// are known from the relocations alone; a pool is known once the instruction
/// holding its operand is decoded, so the readers [`note`](Self::note) every
/// instruction they decode.
pub struct CodeData {
    slots: BTreeMap<u64, u64>,
    ranges: BTreeMap<u64, u64>,
    pool_ends: BTreeSet<u64>,
}

impl CodeData {
    /// The tables of a Borland-linked PE32; `None` on any other image.
    pub fn read(bytes: &[u8]) -> Option<Self> {
        let slots = code_slots(bytes)?;
        let mut data = CodeData { slots: BTreeMap::new(), ranges: BTreeMap::new(), pool_ends: BTreeSet::new() };
        for &site in slots.keys() {
            if in_table(&slots, site) {
                data.insert(site, site + 4);
            }
        }
        data.slots = slots;
        Some(data)
    }

    /// Record the constants the decoded instruction at `at` reads. A read of
    /// bytes `is_code` says are instructions (code that patches its own
    /// operands) is not a constant.
    pub fn note(&mut self, at: u64, len: u32, mnemonic: &str, operands: &str, is_code: impl Fn(u64) -> bool) {
        if len < 5 || mnemonic.eq_ignore_ascii_case("LEA") {
            return;
        }
        let end = at + u64::from(len);
        let reads: Vec<(u64, u64)> = self
            .slots
            .range(at + 1..end - 3)
            .filter(|&(&site, &value)| !in_table(&self.slots, site) && !self.slots.contains_key(&value))
            .filter_map(|(_, &value)| Some((value, memory_width(mnemonic, operands, value)?)))
            .filter(|&(value, width)| !(value..value + width).any(&is_code))
            .collect();
        for (value, width) in reads {
            let end = (value + width).next_multiple_of(4);
            self.insert(value, end);
            self.pool_ends.insert(end);
        }
    }

    /// Record the constants every instruction of `listing` that holds a
    /// relocated word reads.
    pub fn note_listing(&mut self, listing: &crate::listing::Listing) {
        let sites: Vec<u64> = self.slots.keys().copied().collect();
        for site in sites {
            if let Some(insn) = instruction_holding(listing, site) {
                self.note(insn.addr, insn.len, insn.mnemonic.as_str(), &insn.operands, |va| {
                    instruction_holding(listing, va).is_some()
                });
            }
        }
    }

    /// The switch case labels, the code the tables name.
    pub fn labels(&self) -> Vec<u64> {
        let mut labels: Vec<u64> =
            self.slots.iter().filter(|&(&site, _)| in_table(&self.slots, site)).map(|(_, &v)| v).collect();
        labels.sort_unstable();
        labels.dedup();
        labels
    }

    /// Whether any byte of `[lo, hi)` is data.
    pub fn overlaps(&self, lo: u64, hi: u64) -> bool {
        self.ranges.range(..hi).next_back().is_some_and(|(_, &end)| end > lo)
    }

    pub fn contains(&self, va: u64) -> bool {
        self.overlaps(va, va + 1)
    }

    /// Whether a constant pool ends right before `va`: the next function starts there.
    pub fn after_pool(&self, va: u64) -> bool {
        self.pool_ends.contains(&va) && !self.contains(va)
    }

    fn insert(&mut self, mut lo: u64, mut hi: u64) {
        while let Some((&start, &end)) = self.ranges.range(..=hi).next_back().filter(|(_, &end)| end >= lo) {
            self.ranges.remove(&start);
            lo = lo.min(start);
            hi = hi.max(end);
        }
        self.ranges.insert(lo, hi);
    }
}

/// The instruction of `listing` whose bytes hold `va`.
fn instruction_holding(listing: &crate::listing::Listing, va: u64) -> Option<&crate::listing::Insn> {
    (0..16)
        .filter_map(|k| va.checked_sub(k))
        .find_map(|at| listing.instruction_at(at))
        .filter(|insn| va < insn.addr + u64::from(insn.len))
}

/// The width of the memory operand of `operands` whose address is `value`
/// and that `mnemonic` reads (`FLD double ptr [0x4011f4]` is 8), or `None`
/// when `value` is not the address of such an operand. A constant is only
/// read: a store there is code patching its own operands.
fn memory_width(mnemonic: &str, operands: &str, value: u64) -> Option<u64> {
    let token = format!("0x{value:x}");
    let count = operands.split(',').count();
    for (index, operand) in operands.split(',').enumerate() {
        let Some(open) = operand.find('[') else { continue };
        let inside = &operand[open..];
        let hit = inside.match_indices(&token).any(|(at, _)| {
            !inside[at + token.len()..].starts_with(|c: char| c.is_ascii_hexdigit())
        });
        if !hit {
            continue;
        }
        if writes(mnemonic, index, count) {
            return None;
        }
        let Some(size) = operand[..open].trim_end().strip_suffix("ptr") else {
            return operands.split(',').find_map(register_width);
        };
        let size = size.trim_end();
        return Some(match size.rsplit(' ').next()? {
            "byte" => 1,
            "word" => 2,
            "dword" | "float" => 4,
            "qword" => 8,
            "double" if size.ends_with("extended double") => 10,
            "double" => 8,
            "tword" => 10,
            "xmmword" => 16,
            _ => return None,
        });
    }
    None
}

/// Whether x86 `mnemonic` writes its operand `index` of `count`: an x87 store,
/// the destination of a two-operand instruction other than a compare, or the
/// one operand of anything but a push, a multiply or divide, a jump or call,
/// or an x87 load or arithmetic.
fn writes(mnemonic: &str, index: usize, count: usize) -> bool {
    let m = mnemonic.to_ascii_uppercase();
    if ["FST", "FIST", "FNST", "FBSTP", "FSAVE", "FNSAVE"].iter().any(|p| m.starts_with(p)) {
        return true;
    }
    match (index, count) {
        (0, 1) => !(m.starts_with('F') || ["PUSH", "MUL", "IMUL", "DIV", "IDIV", "CALL", "JMP"].contains(&m.as_str())),
        (0, _) => !["CMP", "TEST", "BT", "PUSH"].contains(&m.as_str()),
        _ => false,
    }
}

/// The width of a general register operand (`EAX` 4, `AX` 2, `AL` 1), for the
/// `mov eax,[addr]` form that names no operand size.
fn register_width(operand: &str) -> Option<u64> {
    let reg = operand.trim();
    match reg.len() {
        3 if reg.starts_with('E') && reg.bytes().all(|c| c.is_ascii_uppercase()) => Some(4),
        2 if ["AX", "BX", "CX", "DX", "SI", "DI", "BP", "SP"].contains(&reg) => Some(2),
        2 if ["AL", "BL", "CL", "DL", "AH", "BH", "CH", "DH"].contains(&reg) => Some(1),
        _ => None,
    }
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
    fn a_memory_operand_names_a_constant_as_wide_as_it_reads() {
        assert_eq!(memory_width("FLD", "double ptr [0x4011f4]", 0x4011f4), Some(8));
        assert_eq!(memory_width("FMUL", "float ptr [0x401180]", 0x401180), Some(4));
        assert_eq!(memory_width("FLD", "extended double ptr [0x401180]", 0x401180), Some(10));
        assert_eq!(memory_width("MOV", "EAX,[0x401180]", 0x401180), Some(4));
        assert_eq!(memory_width("FLD", "double ptr [EAX*0x8 + 0x401180]", 0x401180), Some(8));
        assert_eq!(memory_width("PUSH", "0x401180", 0x401180), None);
        assert_eq!(memory_width("MOV", "dword ptr [EAX + 0x4],0x401180", 0x401180), None);
        assert_eq!(memory_width("FLD", "double ptr [0x4011804]", 0x401180), None);
        assert_eq!(memory_width("MOV", "dword ptr [0x401180],EAX", 0x401180), None);
        assert_eq!(memory_width("FSTP", "float ptr [0x401180]", 0x401180), None);
        assert_eq!(memory_width("CMP", "dword ptr [0x401180],0x0", 0x401180), Some(4));
    }

    #[test]
    fn a_pool_runs_to_the_next_multiple_of_4_and_the_next_function_follows() {
        let mut data = CodeData { slots: BTreeMap::from([(0x401129, 0x401130)]), ranges: BTreeMap::new(), pool_ends: BTreeSet::new() };
        data.note(0x401127, 6, "FLD", "double ptr [0x401130]", |_| false);
        data.note(0x401140, 6, "FMUL", "float ptr [0x401130]", |_| false);
        assert!(!data.contains(0x40112f) && data.contains(0x401130) && data.contains(0x401137));
        assert!(!data.contains(0x401138) && data.after_pool(0x401138));
        let mut patched = CodeData { slots: BTreeMap::from([(0x401129, 0x401130)]), ranges: BTreeMap::new(), pool_ends: BTreeSet::new() };
        patched.note(0x401127, 6, "FLD", "double ptr [0x401130]", |va| va == 0x401131);
        assert!(!patched.contains(0x401130));
    }

    #[test]
    fn the_fixture_pools_are_data() {
        let image = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/borlandpool_bcc32.exe")).unwrap();
        let mut data = CodeData::read(&image).expect("a Borland image");
        data.note(0x401127, 6, "FLD", "double ptr [0x401130]", |_| false);
        assert!(data.contains(0x401130) && data.contains(0x401137) && data.after_pool(0x401138));
    }

    #[test]
    fn other_images_yield_nothing() {
        assert!(code_pointers(b"MZ").is_empty());
        assert!(case_labels(&[]).is_empty());
    }
}
