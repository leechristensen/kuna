//! A PE that Borland's linker built loads under the Borland compiler spec (option
//! `borlandabi`): its register arguments are parameters, its stack arguments read
//! first to last, and a float result survives. `off` is the Windows reading.

use crate::common;

const MIX3: &str = "0x401108";
const PICK5: &str = "0x401114";
const SCALE: &str = "0x401130";
const MAIN: &str = "0x401140";

fn decompiled(addr: &str, extra: &[&str]) -> String {
    let image = common::fixture("borlandabi_bcc32.exe");
    let mut args = vec!["decompile", image.as_str(), "--addr", addr];
    args.extend_from_slice(extra);
    let (stdout, stderr, code) = common::run_kuna(&args);
    assert_eq!(code, 0, "kuna decompile {addr} failed: {stderr}");
    stdout
}

#[test]
fn register_arguments_are_parameters() {
    let auto = decompiled(MIX3, &[]);
    assert!(auto.contains("int sub_401108(int a0,int a1,int a2)"), "{auto}");
    assert!(auto.contains("return (a0 * 3 + a1 * 5) - a2;"), "{auto}");
    let off = decompiled(MIX3, &["--option", "borlandabi", "off"]);
    assert!(off.contains("int v1; // eax"), "{off}");
}

#[test]
fn stack_arguments_read_first_to_last() {
    let auto = decompiled(PICK5, &[]);
    assert!(auto.contains("int sub_401114(int a0,int a1,int a2,int a3,int a4)"), "{auto}");
    assert!(auto.contains("return ((a0 - a1) * a2 + a3 * 7) - a4;"), "{auto}");
    let caller = decompiled(MAIN, &[]);
    assert!(caller.contains("sub_401108(a0,4,9)"), "{caller}");
    assert!(caller.contains("sub_401114(v1,2,3,0xb,0xd)"), "{caller}");
    let off = decompiled(PICK5, &["--option", "borlandabi", "off"]);
    assert!(off.contains("int sub_401114(int a0,int a1,int a2,int a3)"), "{off}");
}

#[test]
fn a_float_result_keeps_its_computation() {
    let auto = decompiled(SCALE, &[]);
    assert!(auto.starts_with("long double sub_401130("), "{auto}");
    assert!(auto.starts_with("long double sub_401130(void *a0,float a1,float a2)"), "{auto}");
    assert!(auto.contains("* (long double)a1 + (long double)a2;"), "{auto}");
}

#[test]
fn an_integer_or_void_declaration_does_not_hide_the_x87_result() {
    for return_type in ["int", "void"] {
        let declaration =
            format!("prototype {SCALE} {return_type} __fastcall scale(float f,int *p,float g)");
        let caller = decompiled(MAIN, &["--assert", &declaration, "--assert-strict"]);
        assert!(
            caller.lines().any(|line| line.contains("+= (int)")
                && line.contains("sub_401130(2.0f,(int *)0x40c2b8,1.5f)")),
            "{caller}"
        );
        assert!(!caller.contains("// st0"), "{caller}");

        let callee = decompiled(SCALE, &["--assert", &declaration, "--assert-strict"]);
        assert!(callee.contains("long double sub_401130("), "{callee}");
        assert!(
            callee.contains("x87 return occupies 1 stack slot, declared return occupies 0"),
            "{callee}"
        );
    }
}

#[test]
fn windows_api_imports_keep_their_stdcall_arguments() {
    let image = common::fixture("borlandimports_bcc32.exe");
    let (out, stderr, code) = common::run_kuna(&["decompile", image.as_str(), "--addr", "0x401108"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(out.contains("(void *a0,char *a1,unsigned int a2)"), "{out}");
    assert!(out.contains("lstrlenA(a1)"), "{out}");
    assert!(out.contains("MessageBoxA(a0,a1,"), "{out}");
    assert!(out.contains("SetWindowTextA(a0,"), "{out}");
}

#[test]
fn a_whole_run_passes_stack_arguments_to_runtime_callees() {
    let image = common::fixture("borlandcode_bcc32.exe");
    let (stdout, stderr, code) = common::run_kuna(&["decompile-all", image.as_str(), "--json"]);
    assert_eq!(code, 0, "{stderr}");
    let doc: serde_json::Value = serde_json::from_str(&stdout).expect("decompile-all JSON");
    let main = doc["functions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["address"].as_u64() == Some(0x401204))
        .and_then(|f| f["code"].as_str())
        .expect("main decompiled");
    let cast_args = main
        .split_once("sub_4042a0(")
        .and_then(|(_, call)| call.split_once(");"))
        .map(|(args, _)| args)
        .expect("runtime dynamic cast call");
    assert_eq!(cast_args.split(',').count(), 5, "{main}");
    assert!(cast_args.ends_with(",Shape_typeinfo,Named_typeinfo,0"), "{main}");
    assert!(main.contains("sub_404924(s_40b0f8,"), "{main}");
}

fn bool_fixture(addr: &str, extra: &[&str]) -> String {
    let image = common::fixture("borlandbool_bcc32.exe");
    let mut args = vec!["decompile", image.as_str(), "--addr", addr];
    args.extend_from_slice(extra);
    let (stdout, stderr, code) = common::run_kuna(&args);
    assert_eq!(code, 0, "{stderr}");
    stdout
}

#[test]
fn a_byte_result_and_a_byte_argument_lose_their_stale_high_bytes() {
    let is_open = bool_fixture("0x401108", &[]);
    assert!(is_open.contains("return *a0;"), "{is_open}");
    let main = bool_fixture("0x401120", &[]);
    assert!(main.contains("sub_40111c(") && main.contains(",1);"), "{main}");
    assert!(!main.contains("0xffffff00"), "{main}");
    let kept = bool_fixture("0x401108", &["--option", "gobool", "off"]);
    assert!(kept.contains("0xffffff00"), "{kept}");
}

#[test]
fn the_runtime_ftol_is_a_cast() {
    let main = decompiled("0x401140", &[]);
    assert!(main.contains("(int)(long long)(long double)sub_401130("), "{main}");
    assert!(!main.contains("sub_4062dc"), "{main}");
}

fn decompiled_x87(address: &str, assertions: &[&str]) -> String {
    let image = common::fixture("borlandx87_bcc32.exe");
    let mut args = vec!["decompile", image.as_str(), address, "--assert-strict"];
    for declaration in assertions {
        args.extend(["--assert", declaration]);
    }
    let (code, stderr, status) = common::run_kuna(&args);
    assert_eq!(status, 0, "{stderr}");
    code
}

#[test]
fn a_float_push_after_an_indirect_call_keeps_the_earlier_spill() {
    let code = decompiled_x87("0x4011c8", &[
        "prototype 0x401108 int __fastcall distance(float left,float right)",
        "prototype 0x401134 int __fastcall enqueue(int a,int b,int c,int d,int e,int f,int g,float cost,int h)",
    ]);
    assert!(code.contains("sub_4011c8(void)"), "{code}");
    let spill = code.lines().find_map(|line| {
        line.trim().split_once(" = (float)sub_401108(").map(|(name, _)| name)
    }).expect(&code);
    let enqueue = code.lines().find(|line| line.contains(" = sub_401134(")).expect(&code);
    assert!(enqueue.contains(&format!(" + (long double){spill}")), "{code}");
}

#[test]
fn borland_x87_conversions_keep_the_full_integer() {
    for (address, model) in [("0x401224", "__fastcall"), ("0x401284", "__cdecl"), ("0x401294", "__stdcall")] {
        let declaration = format!("prototype {address} long long {model} wide(double value)");
        let code = decompiled_x87(address, &[&declaration]);
        assert!(code.starts_with("long long ") && code.contains("return (long long)value;"), "{code}");
    }
    let transfer = decompiled_x87("0x401234", &[
        "prototype 0x401234 void __fastcall copy_qword(long long *source,long long *destination)",
    ]);
    assert!(transfer.contains("*destination = *source;"), "{transfer}");
}

#[test]
fn delphi_shapes_in_a_borland_pe_keep_their_return_contracts() {
    let full = decompiled_x87("0x40123c", &["prototype 0x40123c int __fastcall full_stack(void)"]);
    assert!(full.starts_with("long double ") && full.contains("declared return occupies 0"), "{full}");
    let mixed = decompiled_x87("0x40125c", &["prototype 0x40125c int __cdecl mixed_exit(int status)"]);
    assert!(mixed.starts_with("int ") && mixed.contains("stack slot counts at return (0, 1)"), "{mixed}");
    let finally = decompiled_x87("0x401274", &["prototype 0x401274 int __fastcall finally_dispatch(void)"]);
    assert!(finally.starts_with("int ") && finally.contains("return 7;"), "{finally}");
    let overflow = decompiled_x87("0x4012a4", &["prototype 0x4012a4 unsigned __fastcall stack_overflow(void)"]);
    assert!(overflow.starts_with("unsigned int ") && !overflow.contains("declared return occupies"), "{overflow}");
}
