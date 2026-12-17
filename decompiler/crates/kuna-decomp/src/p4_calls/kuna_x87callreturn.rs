//! Reconcile a scalar declaration with the x87 result proved by an i386 body.

use std::collections::{BTreeMap, BTreeSet};

use kuna_base::{address::Address, space::spacetype};
use kuna_num::{opcodes::OpCode, pcoderaw::VarnodeData};
use kuna_sleigh::translate::{varnode_data_from_storage, PcodeEmit, Translate};

use crate::{
    architecture::Architecture,
    dtype::{type_class, type_metatype, Datatype},
    fspec::{parameter_pieces_flags, FuncProto, ParameterPieces},
    funcdata::Funcdata,
};

const MAX_INSTRUCTIONS: usize = 128;

struct Registers {
    stack: Vec<VarnodeData>,
    tag: VarnodeData,
}

impl Registers {
    fn new(tr: &dyn Translate) -> Option<Self> {
        let stack = (0..8)
            .map(|index| tr.probe_register(&format!("ST{index}")))
            .collect::<Option<Vec<_>>>()?;
        let tag = tr.probe_register("FPUTagWord")?;
        Some(Self {
            stack: stack.iter().map(varnode_data_from_storage).collect(),
            tag: varnode_data_from_storage(&tag),
        })
    }
}

struct Instruction<'a> {
    registers: &'a Registers,
    live: u8,
    undefined: Vec<VarnodeData>,
    target: Option<Address>,
    fallthrough: bool,
    returns: bool,
    unsupported: bool,
    pop_copies: usize,
    push_copies: usize,
    push_was_full: bool,
}

impl Instruction<'_> {
    fn track_shift(&mut self, copy: Option<(usize, usize)>, was_full: bool) {
        if copy == Some((self.pop_copies, self.pop_copies + 1)) {
            self.pop_copies += 1;
            if self.pop_copies == 7 {
                // The SLEIGH pop moves ST7 into ST6 without clearing ST7.
                self.live &= 0x7f;
                self.pop_copies = 0;
            }
        } else {
            self.pop_copies = 0;
        }

        let destination = 7 - self.push_copies;
        if copy == Some((destination, destination - 1)) {
            if self.push_copies == 0 {
                self.push_was_full = was_full;
            }
            self.push_copies += 1;
            if self.push_copies == 7 {
                self.unsupported |= self.push_was_full;
                self.push_copies = 0;
            }
        } else {
            self.push_copies = 0;
        }
    }
}

impl PcodeEmit for Instruction<'_> {
    fn dump(
        &mut self,
        address: &Address,
        op: OpCode,
        out: Option<&VarnodeData>,
        inputs: &[VarnodeData],
    ) {
        match op {
            OpCode::CPUI_RETURN => {
                self.returns = true;
                self.fallthrough = false;
            }
            OpCode::CPUI_BRANCH | OpCode::CPUI_CBRANCH => {
                // A constant-space target is a branch within this instruction.
                if let Some(target) = inputs.first().filter(|v| {
                    v.space
                        .as_ref()
                        .zip(address.get_space())
                        .is_some_and(|(a, b)| a.get_index() == b.get_index())
                }) {
                    self.target = Some(target.get_addr());
                    self.fallthrough = op == OpCode::CPUI_CBRANCH;
                } else {
                    self.unsupported = true;
                }
            }
            OpCode::CPUI_CALL
            | OpCode::CPUI_CALLIND
            | OpCode::CPUI_BRANCHIND
            | OpCode::CPUI_CALLOTHER => {
                self.unsupported = true;
            }
            _ => {}
        }

        let reads_empty = inputs.iter().any(|input| {
            self.undefined.contains(input)
                || self
                    .registers
                    .stack
                    .iter()
                    .position(|slot| slot == input)
                    .is_some_and(|index| self.live & (1 << index) == 0)
        });
        if out == Some(&self.registers.tag) {
            self.unsupported = true;
        }
        let output_slot =
            out.and_then(|reg| self.registers.stack.iter().position(|slot| slot == reg));
        let temporary = out.filter(|v| {
            v.space
                .as_ref()
                .is_some_and(|s| s.get_type() == spacetype::IPTR_INTERNAL)
        });

        // SLEIGH shifts all eight slots, including empty ones, using COPYs.
        // Only the active slots may take part in arithmetic or escape the stack.
        if reads_empty && (op != OpCode::CPUI_COPY || output_slot.is_none() && temporary.is_none())
        {
            self.unsupported = true;
        }
        if op == OpCode::CPUI_COPY
            && output_slot == Some(0)
            && self.live & 1 == 0
            && inputs
                .first()
                .is_some_and(|source| source == &self.registers.stack[1])
        {
            self.unsupported = true;
        }
        let was_full = self.live == 0xff;
        if let Some(index) = output_slot {
            if reads_empty {
                self.live &= !(1 << index);
            } else {
                self.live |= 1 << index;
            }
        }
        let copy = if op == OpCode::CPUI_COPY {
            output_slot.zip(
                inputs
                    .first()
                    .and_then(|source| self.registers.stack.iter().position(|slot| slot == source)),
            )
        } else {
            None
        };
        self.track_shift(copy, was_full);
        if let Some(temp) = temporary {
            self.undefined.retain(|prev| prev != temp);
            if reads_empty {
                self.undefined.push(temp.clone());
            }
        }
    }
}

fn return_depths(tr: &dyn Translate, registers: &Registers, entry: &Address) -> Option<u16> {
    let mut seen = BTreeSet::new();
    let mut pending = vec![(entry.clone(), 0)];
    let mut depths = 0;
    while let Some((address, live)) = pending.pop() {
        if !seen.insert((address.clone(), live)) {
            continue;
        }
        if seen.len() > MAX_INSTRUCTIONS {
            return None;
        }
        let mut inst = Instruction {
            registers,
            live,
            undefined: Vec::new(),
            target: None,
            fallthrough: true,
            returns: false,
            unsupported: false,
            pop_copies: 0,
            push_copies: 0,
            push_was_full: false,
        };
        let len = tr.one_instruction(&mut inst, &address).ok()?;
        // Only a contiguous stack has a known depth.
        if len <= 0 || inst.unsupported || inst.live & inst.live.wrapping_add(1) != 0 {
            return None;
        }
        if inst.returns {
            depths |= 1 << inst.live.count_ones();
        }
        if let Some(target) = inst.target {
            pending.push((target, inst.live));
        }
        if inst.fallthrough {
            pending.push((&address + i64::from(len), inst.live));
        }
    }
    (depths != 0).then_some(depths)
}

fn non_float_output(ty: &Datatype) -> bool {
    matches!(
        ty.get_metatype(),
        type_metatype::TYPE_VOID
            | type_metatype::TYPE_INT
            | type_metatype::TYPE_UINT
            | type_metatype::TYPE_BOOL
    )
}

fn conflicting_output(proto: &FuncProto) -> bool {
    proto.is_output_locked()
        && !proto.has_custom_storage()
        && !proto.has_effect_override()
        && proto.get_output().get_flags() & parameter_pieces_flags::CUSTOM_STORAGE == 0
        && proto
            .get_output_type()
            .is_some_and(|ty| non_float_output(ty))
}

/// Decode candidates while the translator is still reachable. Keep the evidence
/// local to the current flow so reflow also checks any newly resolved calls.
pub(crate) fn seed(arch: &Architecture, data: &mut Funcdata) {
    let Some(code) = arch.manage().get_default_code_space() else {
        return;
    };
    if code.get_addr_size() != 4 || arch.translate().probe_register("ST0").is_none() {
        return;
    }
    let mut candidates = BTreeSet::new();
    if conflicting_output(data.get_func_proto()) {
        candidates.insert(data.get_address().clone());
    }
    for index in 0..data.num_calls() {
        let call = data.get_call_specs(index);
        let entry = call.get_entry_address();
        if !entry.is_invalid()
            && (conflicting_output(call.proto())
                || data
                    .get_arch()
                    .callee_proto_pieces(entry)
                    .is_some_and(|pieces| {
                        pieces.output_storage.is_none()
                            && pieces.outtype.is_some_and(|ty| non_float_output(&ty))
                    }))
        {
            candidates.insert(entry.clone());
        }
    }
    let mut depths = BTreeMap::new();
    if !candidates.is_empty() {
        if let Some(registers) = Registers::new(arch.translate()) {
            let top = &registers.stack[0];
            for entry in candidates {
                if data
                    .kuna_callee_ret_writes(&entry)
                    .is_some_and(|writes| writes.proves_untouched(&top.get_addr(), top.size as i32))
                {
                    continue;
                }
                if let Some(mask) = return_depths(arch.translate(), &registers, &entry) {
                    // A Delphi finally dispatch can use RET with a local address
                    // pushed onto ESP. Only count returns to the caller.
                    use crate::p4_calls::kuna_calleepurge::{summary, Effect};
                    if mask & !1 != 0
                        && matches!(summary(arch, &entry, 0).effect, Effect::Balanced(_))
                    {
                        depths.insert(entry, mask);
                    }
                }
            }
        }
    }
    data.kuna_x87_return_depths = depths;
}

fn corrected_output(
    data: &Funcdata,
    entry: &Address,
    proto: &FuncProto,
) -> Option<ParameterPieces> {
    if data.kuna_x87_return_depths.get(entry) != Some(&0b10) {
        return None;
    }
    let arch = data.get_arch();
    let register = arch.manage().register_lookup()?.probe_register("ST0")?;
    let addr = Address::new(register.space?, register.offset);
    let size = register.size as i32;
    if !proto.model().output().get_entry().iter().any(|entry| {
        entry.get_type() == type_class::TYPECLASS_FLOAT && entry.justified_contain(&addr, size) == 0
    }) {
        return None;
    }
    let ty = arch
        .types()?
        .get_base(size, type_metatype::TYPE_FLOAT)
        .ok()?;
    Some(ParameterPieces {
        addr,
        type_: Some(ty),
        flags: 0,
    })
}

pub(crate) fn repair_function(data: &mut Funcdata) {
    let proto = data.get_func_proto();
    if !supports_repair(proto) {
        return;
    }
    let Some(&depths) = data.kuna_x87_return_depths.get(data.get_address()) else {
        return;
    };
    if let Some(result) = corrected_output(data, data.get_address(), data.get_func_proto()) {
        let original = data.get_func_proto().get_output();
        data.kuna_x87_original_output = Some(ParameterPieces {
            addr: original.get_address(),
            type_: original.get_type().cloned(),
            flags: original.get_flags(),
        });
        let proto = data.get_func_proto_mut();
        proto.set_output(&result);
        proto.set_output_lock(true);
    }
    if depths == 0b10 {
        data.warning_header("x87 return occupies 1 stack slot, declared return occupies 0");
    } else {
        let counts = (0..=8)
            .filter(|depth| depths & (1 << depth) != 0)
            .map(|depth| depth.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        data.warning_header(&format!(
            "x87 stack slot counts at return ({counts}), declared return occupies 0"
        ));
    }
}

fn supports_repair(proto: &FuncProto) -> bool {
    conflicting_output(proto) && proto.has_model() && proto.get_inject_upon_return() < 0
}

pub(crate) fn repair_call(data: &mut Funcdata, index: i32) {
    let call = data.get_call_specs(index);
    if !supports_repair(call.proto()) {
        return;
    }
    if let Some(result) = corrected_output(data, call.get_entry_address(), call.proto()) {
        let name = if call.get_name().is_empty() {
            format!("callee at {:#x}", call.get_entry_address().get_offset())
        } else {
            call.get_name().to_owned()
        };
        let address = data
            .obank()
            .get(call.get_op())
            .map(|op| op.get_addr().clone());
        let proto = data.get_call_specs_mut(index).proto_mut();
        proto.set_output(&result);
        proto.set_output_lock(true);
        if let Some(address) = address {
            data.warning(
                &format!("{name} returns 1 x87 stack slot, declared return occupies 0"),
                &address,
            );
        }
    }
}
