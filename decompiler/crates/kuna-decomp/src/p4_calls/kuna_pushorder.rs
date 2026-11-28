//! (kuna) Stack arguments pushed first to last (`<pentry pushorder="lefttoright">`).
//!
//! A convention that pushes its stack arguments in source order (Borland's register
//! convention, Pascal) puts the first one at the highest address of the argument area.
//! Slots keep their upstream numbering, so model scoring and the hole and chain
//! checks of `fillinMap` read the stack as they do for any other convention; only the
//! order of the result changes. [`order_trials`] lists the entry's used trials from the
//! highest address down once `fillinMap` has marked them, which is the order a
//! function's parameters and a call's arguments are built in. [`compact`] mirrors a
//! known prototype's stack assignment the same way.

use super::fspec::param_entry_flags::LEFT_TO_RIGHT;
use super::fspec::{ParamEntry, ParamTrial, ParameterPieces};
use kuna_base::{
    address::Address,
    error::{KunaError, KunaResult},
    space::{spacetype, AddrSpace},
    xml::Element,
};
use std::rc::Rc;

/// Read the `pushorder` attribute of a `<pentry>`.
pub(crate) fn decode(entry: &Element, space: &AddrSpace, alignment: i32, size: i32) -> KunaResult<u32> {
    let value = (0..entry.get_num_attributes())
        .find(|&i| entry.get_attribute_name(i) == "pushorder")
        .map(|i| entry.get_attribute_value_at(i));
    match value {
        None | Some(b"righttoleft") => Ok(0),
        Some(b"lefttoright")
            if space.get_type() == spacetype::IPTR_SPACEBASE && alignment > 0 && alignment != size =>
        {
            Ok(LEFT_TO_RIGHT)
        }
        Some(b"lefttoright") => Err(KunaError::lowlevel("pentry pushorder requires aligned stack storage")),
        Some(_) => Err(KunaError::lowlevel("bad pentry pushorder")),
    }
}

/// Reverse each left-to-right entry's run of trials, which the slot sort left in
/// address order.
pub(crate) fn order_trials(trials: &mut [ParamTrial], entries: &[ParamEntry]) {
    let on_entry = |t: &ParamTrial, e: usize| t.get_entry() == Some(e);
    for (index, _) in entries.iter().enumerate().filter(|(_, e)| e.is_left_to_right()) {
        let Some(first) = trials.iter().position(|t| on_entry(t, index)) else {
            continue;
        };
        let end = first + trials[first..].iter().take_while(|t| on_entry(t, index)).count();
        trials[first..end].reverse();
    }
}

/// Under a convention with a left-to-right stack entry, mark inactive each unused
/// register hole (an `unref` trial the trial map added) that no genuinely used
/// register follows. Borland's register convention passes a floating-point
/// argument on the stack whatever registers are free, so `f(float, int *, float)`
/// takes its pointer in EAX and leaves EDX and ECX empty: they are not
/// parameters the function ignores.
pub(crate) fn drop_register_holes(trials: &mut [ParamTrial], entries: &[ParamEntry]) {
    if !entries.iter().any(|e| e.is_left_to_right()) {
        return;
    }
    let register = |t: &ParamTrial| {
        t.get_entry().and_then(|e| entries.get(e)).is_some_and(|e| e.get_space().get_type() != spacetype::IPTR_SPACEBASE)
    };
    let last_used = trials.iter().rposition(|t| register(t) && t.is_active() && !t.is_unref());
    let from = last_used.map_or(0, |i| i + 1);
    for t in trials[from..].iter_mut() {
        if register(t) && t.is_active() && t.is_unref() {
            t.mark_inactive();
        }
    }
}

/// Mirror a known prototype's arguments on each left-to-right entry within the area
/// they occupy, so the first argument sits highest. `status` is the slot count each
/// group consumed.
pub(crate) fn compact(entries: &[ParamEntry], status: &[i32], res: &mut [ParameterPieces]) {
    for entry in entries.iter().filter(|e| e.is_left_to_right()) {
        let align = entry.get_align() as u64;
        let used = match status.get(entry.get_group() as usize) {
            Some(&used) if used > 0 => used as u64 * align,
            _ => continue,
        };
        let space = entry.get_space();
        let base = entry.get_base();
        for piece in res.iter_mut() {
            let offset = piece.addr.get_offset();
            if piece.addr.get_space().is_none_or(|s| s.get_index() != space.get_index())
                || !(base..base + used).contains(&offset)
            {
                continue;
            }
            let size = piece.type_.as_ref().map_or(align, |t| t.get_size().max(1) as u64);
            let span = size.div_ceil(align) * align;
            let mirrored = base + used - (offset - base) - span;
            piece.addr = Address::new(Rc::clone(space), mirrored);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_accepts_only_aligned_stack_entries() {
        let stack = AddrSpace::new(spacetype::IPTR_SPACEBASE, "stack", false, 4, 1, 5, 0, 0, 0);
        let register = AddrSpace::new(spacetype::IPTR_PROCESSOR, "register", false, 4, 1, 3, 0, 0, 0);
        let mut entry = Element::new();
        assert_eq!(decode(&entry, &stack, 4, 500).unwrap(), 0);
        entry.add_attribute("pushorder", b"lefttoright");
        assert_eq!(decode(&entry, &stack, 4, 500).unwrap(), LEFT_TO_RIGHT);
        assert!(decode(&entry, &register, 0, 4).is_err());
        assert!(decode(&entry, &stack, 0, 4).is_err());
        assert!(decode(&entry, &stack, 4, 4).is_err());
        let mut entry = Element::new();
        entry.add_attribute("pushorder", b"righttoleft");
        assert_eq!(decode(&entry, &stack, 4, 500).unwrap(), 0);
        let mut entry = Element::new();
        entry.add_attribute("pushorder", b"sideways");
        assert!(decode(&entry, &stack, 4, 500).is_err());
    }
}
