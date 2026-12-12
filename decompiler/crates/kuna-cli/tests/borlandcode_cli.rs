//! A Borland-linked PE's relocated code pointers are function entries (option
//! `borlandcode`): the virtual methods only a vtable reaches are discovered, and
//! the walk that roots on them finds the program in the `fast` preset too. The
//! class names `borlandrtti` reads would also make the methods entries, so it is
//! off here.

use crate::common;

const DISPATCH: u64 = 0x401108;
const METHODS: [u64; 5] = [0x401328, 0x40133c, 0x40138c, 0x40139c, 0x4013a4];

fn inventory(mode: &str, option: &str) -> Vec<u64> {
    let image = common::fixture("borlandcode_bcc32.exe");
    let (stdout, stderr, code) = common::run_kuna(&[
        "functions", image.as_str(), "--json", "--mode", mode, "--option", "borlandcode", option,
        "--option", "borlandrtti", "off",
    ]);
    assert_eq!(code, 0, "kuna functions failed: {stderr}");
    let doc: serde_json::Value = serde_json::from_str(&stdout).expect("functions JSON");
    doc["functions"].as_array().unwrap().iter().map(|f| f["address"].as_u64().unwrap()).collect()
}

#[test]
fn vtable_only_methods_are_functions() {
    for mode in ["reliable", "fast"] {
        let on = inventory(mode, "on");
        for method in METHODS {
            assert!(on.contains(&method), "{mode}: {method:#x} missing");
        }
        let off = inventory(mode, "off");
        assert!(METHODS.iter().all(|m| !off.contains(m)), "{mode} off found a vtable-only method");
    }
}

#[test]
fn the_fast_walk_roots_on_the_startup_records() {
    assert!(inventory("fast", "on").contains(&DISPATCH));
    assert!(!inventory("fast", "off").contains(&DISPATCH));
}

#[test]
fn no_entry_inside_the_switch() {
    let on = inventory("reliable", "on");
    assert!(!on.iter().any(|&a| a > DISPATCH && a < 0x40118c), "{on:x?}");
}

const POOLS: [(u64, u64); 3] = [(0x401118, 0x40111c), (0x401130, 0x401138), (0x40117c, 0x40118c)];
const AFTER_POOLS: [u64; 2] = [0x401138, 0x40118c];

fn pool_inventory(option: &str) -> Vec<u64> {
    let image = common::fixture("borlandpool_bcc32.exe");
    let (stdout, stderr, code) = common::run_kuna(&[
        "functions", image.as_str(), "--json", "--mode", "reliable", "--option", "borlandcode", option,
    ]);
    assert_eq!(code, 0, "kuna functions failed: {stderr}");
    let doc: serde_json::Value = serde_json::from_str(&stdout).expect("functions JSON");
    doc["functions"].as_array().unwrap().iter().map(|f| f["address"].as_u64().unwrap()).collect()
}

#[test]
fn no_entry_inside_a_constant_pool_and_the_next_function_is_found() {
    let on = pool_inventory("on");
    for (lo, hi) in POOLS {
        assert!(!on.iter().any(|&a| a >= lo && a < hi), "an entry inside the pool {lo:#x}..{hi:#x}: {on:x?}");
    }
    for next in AFTER_POOLS {
        assert!(on.contains(&next), "{next:#x} after a pool missing from {on:x?}");
    }
    let off = pool_inventory("off");
    assert!(AFTER_POOLS.iter().all(|a| !off.contains(a)), "borlandcode off found {AFTER_POOLS:x?}");
}
