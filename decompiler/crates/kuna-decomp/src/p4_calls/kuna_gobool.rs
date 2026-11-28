//! **gobool** — narrow a Go boolean return's stale-high concatenation
//! (`docs/multilang.md` W4, the Go pack's return-ABI reading).
//!
//! ```text
//!   v2 = CONCAT71((undefined7)(v2 >> 8), a0[2] == '_');   -->  return a0[2] == '_';
//!   return v2 & 0xffffffff;
//! ```
//!
//! Go's ABI materializes a `bool` result as 0/1 in the LOW BYTE of the return
//! register and leaves the upper bytes unspecified: the compiler emits a bare
//! `SETcc AL` with no zeroing `XOR`, so the lifted dataflow is a
//! `PIECE(stale7, bool1)` feeding the `RETURN` — printed as the `CONCAT71`
//! artifact above. `SubvariableFlow::try_return_pull` rightly refuses to
//! narrow it (nothing proves the high bytes zero), and rustc never triggers
//! this because it zeroes first. The option asserts the ABI fact instead: a
//! RETURN whose value is a 7+1 concatenation whose low byte is a boolean
//! definition returns THAT BOOLEAN, so the value is rewritten to
//! `ZEXT(bool)` and the stale concatenation dies to ordinary dead code.
//!
//! The high bytes' content is deliberately overwritten (zeroed) — the
//! declared, documented intent of the option, mirroring `rustabi`'s reading
//! of the ScalarPair ABI: at `auto` (the default) the rule acts only when the
//! image's source language is Go, where those bytes are unspecified by the
//! ABI; `always` drops the language test (no-signal corpora, the stage test);
//! `off` keeps the faithful concatenation.

use kuna_num::opcodes::OpCode;

use kuna_base::types::int4;

use crate::context::OpId;
use crate::funcdata::Funcdata;
use crate::action::{ActionGroupList, Rule};

/// The three-valued `gobool` gate (the `gomorestack` pattern).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GoBoolMode {
    /// Keep the faithful concatenation.
    Off,
    /// Narrow when the image's source language is Go (the shipped default).
    #[default]
    Auto,
    /// Narrow whatever the detected language.
    Always,
}

impl GoBoolMode {
    /// The catalog `current` token.
    pub fn as_str(self) -> &'static str {
        match self {
            GoBoolMode::Off => "off",
            GoBoolMode::Auto => "auto",
            GoBoolMode::Always => "always",
        }
    }

    /// Stored form for the `Architecture` field.
    pub fn as_u8(self) -> u8 {
        match self {
            GoBoolMode::Off => 0,
            GoBoolMode::Auto => 1,
            GoBoolMode::Always => 2,
        }
    }

    /// Inverse of [`GoBoolMode::as_u8`] (unknown values read as `Off`).
    pub fn from_u8(v: u8) -> GoBoolMode {
        match v {
            1 => GoBoolMode::Auto,
            2 => GoBoolMode::Always,
            _ => GoBoolMode::Off,
        }
    }
}

/// Parse an `option gobool` value.
pub fn parse_gobool_mode(value: &str) -> Result<(GoBoolMode, String), String> {
    let mode = match value.trim().to_ascii_lowercase().as_str() {
        "off" | "0" | "false" => GoBoolMode::Off,
        "auto" | "" => GoBoolMode::Auto,
        "always" | "on" | "1" | "true" => GoBoolMode::Always,
        other => {
            return Err(format!("unknown gobool value {other:?} (expected off, auto or always)"))
        }
    };
    Ok((mode, format!("Go boolean-return narrowing set to {}", mode.as_str())))
}

/// Is `code` an opcode whose output is a genuine boolean (0/1) byte?
fn produces_boolean(code: OpCode) -> bool {
    matches!(
        code,
        OpCode::CPUI_INT_EQUAL
            | OpCode::CPUI_INT_NOTEQUAL
            | OpCode::CPUI_INT_LESS
            | OpCode::CPUI_INT_SLESS
            | OpCode::CPUI_INT_LESSEQUAL
            | OpCode::CPUI_INT_SLESSEQUAL
            | OpCode::CPUI_INT_CARRY
            | OpCode::CPUI_INT_SCARRY
            | OpCode::CPUI_INT_SBORROW
            | OpCode::CPUI_BOOL_NEGATE
            | OpCode::CPUI_BOOL_XOR
            | OpCode::CPUI_BOOL_AND
            | OpCode::CPUI_BOOL_OR
            | OpCode::CPUI_FLOAT_EQUAL
            | OpCode::CPUI_FLOAT_NOTEQUAL
            | OpCode::CPUI_FLOAT_LESS
            | OpCode::CPUI_FLOAT_LESSEQUAL
            | OpCode::CPUI_FLOAT_NAN
    )
}

/// Is `vn` the one-byte result a stale-high return carries: a boolean-producing
/// operation or the constant 0 or 1 (Borland's `mov al,1`), or, under the Borland
/// register convention, any byte, since a wider result sets the whole register?
fn is_boolean_byte(data: &Funcdata, vn: crate::context::VarnodeId) -> bool {
    let Some(v) = data.vbank().get(vn) else { return false };
    if v.get_size() != 1 {
        return false;
    }
    if data.get_arch().borland_language {
        return true;
    }
    if v.is_constant() {
        return v.get_offset() <= 1;
    }
    v.get_def()
        .and_then(|d| data.obank().get(d))
        .is_some_and(|d| produces_boolean(d.code()))
}

/// The boolean low byte of a `size`-byte return value whose upper bytes are stale:
/// `PIECE(stale, bool1)`, or that concatenation folded to
/// `(stale & 0xff..00) | ZEXT(bool1)` / `(stale & 0xff..00) | c` with `c` 0 or 1.
/// For the constant form the byte is materialized as a new constant.
fn stale_high_boolean(
    data: &mut Funcdata,
    value: crate::context::VarnodeId,
    size: int4,
) -> Option<crate::context::VarnodeId> {
    let mut def = data.vbank().get(value)?.get_def()?;
    for _ in 0..4 {
        let d = data.obank().get(def)?;
        if d.code() != OpCode::CPUI_COPY {
            break;
        }
        def = data.vbank().get(d.get_in(0)?)?.get_def()?;
    }
    let d = data.obank().get(def)?;
    match d.code() {
        OpCode::CPUI_PIECE => {
            let (hi, lo) = (d.get_in(0)?, d.get_in(1)?);
            let hi_ok = data.vbank().get(hi).map(|v| v.get_size()) == Some(size - 1);
            (hi_ok && is_boolean_byte(data, lo)).then_some(lo)
        }
        OpCode::CPUI_INT_OR => {
            let mask = (1u64 << (8 * size.min(8) as u32 - 1) << 1).wrapping_sub(1) & !0xff;
            let (a, b) = (d.get_in(0)?, d.get_in(1)?);
            let masks_high = |vn| {
                data.vbank().get(vn).and_then(|v| v.get_def()).and_then(|o| data.obank().get(o)).is_some_and(|o| {
                    o.code() == OpCode::CPUI_INT_AND
                        && o.get_in(1).and_then(|c| data.vbank().get(c)).is_some_and(|c| c.is_constant() && c.get_offset() == mask)
                })
            };
            let low = if masks_high(a) { b } else if masks_high(b) { a } else { return None };
            let lv = data.vbank().get(low)?;
            if lv.is_constant() {
                let c = lv.get_offset();
                return (c <= 1 || data.get_arch().borland_language).then(|| data.new_constant(1, c & 0xff));
            }
            let zx = data.obank().get(lv.get_def()?)?;
            if zx.code() != OpCode::CPUI_INT_ZEXT {
                return None;
            }
            let byte = zx.get_in(0)?;
            is_boolean_byte(data, byte).then_some(byte)
        }
        _ => None,
    }
}

/// (kuna) `RuleGoBoolReturn` — rewrite `RETURN(PIECE(stale7, bool1))` into
/// `RETURN(ZEXT(bool1))` (option `gobool`, default auto).
pub struct RuleGoBoolReturn {
    /// Unit-test OR-override of the mode gate (the scheduled instance
    /// registers `false` and reads the live mode off the ArchContext).
    enabled: bool,
    /// Rule group (C++ `Rule::basegroup`).
    group: String,
}

impl RuleGoBoolReturn {
    /// Construct in group `g`; `enabled` forces the rule on (unit tests).
    pub fn with_group(enabled: bool, g: impl Into<String>) -> RuleGoBoolReturn {
        RuleGoBoolReturn { enabled, group: g.into() }
    }
}

/// Is the narrowing live for this function?
pub fn live(data: &Funcdata) -> bool {
    match GoBoolMode::from_u8(data.get_arch().go_bool) {
        GoBoolMode::Off => false,
        GoBoolMode::Auto => {
            data.get_arch().source_lang.is_go() || data.get_arch().borland_language
        }
        GoBoolMode::Always => true,
    }
}

impl Rule for RuleGoBoolReturn {
    fn get_op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CPUI_RETURN, OpCode::CPUI_CALL, OpCode::CPUI_CALLIND]
    }

    fn clone_rule(&self, grouplist: &ActionGroupList) -> Option<Box<dyn Rule>> {
        if !grouplist.contains(&self.group) {
            return None;
        }
        Some(Box::new(RuleGoBoolReturn { enabled: self.enabled, group: self.group.clone() }))
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata) -> int4 {
        if !self.enabled && !live(data) {
            return 0;
        }
        let Some(o) = data.obank().get(op) else { return 0 };
        let code = o.code();
        let slots: Vec<int4> = if code == OpCode::CPUI_RETURN {
            // RETURN carries the value in slot 1 (slot 0 is the return address).
            vec![1]
        } else if data.get_arch().borland_language {
            // A call's arguments under the Borland register convention (slot 0 is
            // the target).
            (1..o.num_input()).collect()
        } else {
            return 0;
        };
        let mut changed = 0;
        for slot in slots {
            changed |= narrow_slot(data, op, slot);
        }
        changed
    }
}

/// Rewrite input `slot` of `op` from a stale-high concatenation to `ZEXT(byte)`.
/// The concatenation loses its reader and dies to ordinary dead code, taking the
/// stale high bytes with it.
fn narrow_slot(data: &mut Funcdata, op: OpId, slot: int4) -> int4 {
    let Some(vn) = data.obank().get(op).and_then(|o| o.get_in(slot)) else { return 0 };
    let Some(v) = data.vbank().get(vn) else { return 0 };
    let size = v.get_size();
    if size < 2 || !v.is_written() {
        return 0;
    }
    let Some(lo) = stale_high_boolean(data, vn, size) else { return 0 };
    let at = data.obank().get(op).expect("narrowed op").get_addr().clone();
    let zext = data.new_op(1, at);
    data.op_set_opcode_code(zext, OpCode::CPUI_INT_ZEXT);
    if data.op_set_input(zext, lo, 0).is_err() {
        return 0;
    }
    let Ok(out) = data.new_unique_out(size, zext) else { return 0 };
    data.op_insert_before(zext, op);
    if data.op_set_input(op, out, slot).is_err() {
        return 0;
    }
    1
}

#[cfg(test)]
#[path = "kuna_gobool/tests.rs"]
mod tests;
