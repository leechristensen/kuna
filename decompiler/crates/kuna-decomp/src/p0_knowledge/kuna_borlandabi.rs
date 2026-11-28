//! (kuna) The `borlandabi` option: select the Borland compiler spec for a 32-bit x86
//! PE that Borland's linker built.
//!
//! Borland C++ (`-pr`, `__fastcall`) and Delphi (`register`) pass the first three
//! arguments that fit a register in EAX, EDX and ECX and push the rest first to
//! last, where the Windows default model reads every argument from the stack. Under
//! that model a Borland function's register parameters are uninitialized locals and
//! its calls drop their first three arguments. With `borlandabi auto` (the default) an
//! image the loader recognizes as Borland's (`kuna_analysis::loader::kuna_borlandpe`)
//! composes the `:borlandcpp` compiler field in its SLEIGH language id; every other
//! image is untouched.
//!
//! The language id is composed inside `load file`, upstream of every per-function
//! `option` command, so the choice travels on `LoadOptions::borlandabi`
//! ([`crate::kuna_loadoptions`]), which the CLI carries in [`BORLANDABI_ENV`].

/// Environment variable carrying the `borlandabi` choice into the load path.
/// Absent or any value other than the off-tokens means **enabled** (`auto`).
pub const BORLANDABI_ENV: &str = "KUNA_BORLANDABI";

/// Whether Borland compiler-spec selection is enabled for the load in progress.
pub fn borlandabi_env_enabled() -> bool {
    crate::kuna_loadoptions::scoped(|o| o.borlandabi).unwrap_or_else(crate::kuna_loadoptions::env::borlandabi)
}

/// Export a `set_kuna_option("borlandabi", val)` toggle to [`BORLANDABI_ENV`] so a
/// later `load file` in the same process sees the choice.
pub fn set_borlandabi_env(on: bool) {
    std::env::set_var(BORLANDABI_ENV, if on { "auto" } else { "off" });
}

/// Whether `archid` is a language composed with the Borland compiler spec.
pub fn is_borland_language(archid: &str) -> bool {
    archid.ends_with(":borlandcpp")
}

/// Parse an `option borlandabi` value (`auto`/on-tokens enable, off-tokens disable).
pub fn parse_borlandabi(value: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "auto" | "on" | "1" | "true" | "" => Ok(true),
        "off" | "0" | "false" => Ok(false),
        other => Err(format!("unknown borlandabi value {other:?} (expected auto or off)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn borlandabi_values_parse_and_refuse() {
        for on in ["auto", "on", "1", "true", "", " AUTO "] {
            assert_eq!(parse_borlandabi(on), Ok(true), "{on}");
        }
        for off in ["off", "0", "false", " OFF "] {
            assert_eq!(parse_borlandabi(off), Ok(false), "{off}");
        }
        assert!(parse_borlandabi("always").is_err());
    }
}
