//! (kuna `borlandabi`) Recognize a 32-bit x86 PE that Borland's linker built.
//!
//! Borland's `tlink32`/`ilink32` (C++Builder, Borland C++, Delphi) stamp linker
//! version 2.25, write no MSVC `Rich` header, and place their own DOS stub: the
//! 16-byte program at 0x40 and the message "This program must be run under Win32"
//! (Ghidra's `PeLoader.CompilerOpinion` matches the same two). A tool that swaps in a
//! DOS-extender stub keeps the linker stamp and the runtime's "Borland C++ -
//! Copyright" banner. The header offset (0x100 or 0x200) does not separate Delphi from
//! C++: `ilink32` output sits at 0x100 too, so no such split is made.

const STUB: [u8; 16] = [
    0xBA, 0x10, 0x00, 0x0E, 0x1F, 0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21, 0x90, 0x90,
];
const STUB_MESSAGE: &[u8] = b"This program must be run under Win32\r\n$";
const BANNER: &[u8] = b"Borland C++ - Copyright";

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Whether `bytes` is a PE32 i386 image that Borland's linker built.
pub fn is_borland_pe(bytes: &[u8]) -> bool {
    let word = |at: usize| bytes.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let Some(header) = bytes.get(0x3c..0x40).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize) else {
        return false;
    };
    if bytes.get(..2) != Some(b"MZ")
        || bytes.get(header..header + 4) != Some(b"PE\0\0")
        || word(header + 4) != Some(0x14c)
        || word(header + 24) != Some(0x10b)
        || crate::sourcelang::has_rich_header(bytes)
    {
        return false;
    }
    let dos = bytes.get(0x40..header.max(0x40)).unwrap_or(&[]);
    if dos.starts_with(&STUB) && contains(dos, STUB_MESSAGE) {
        return true;
    }
    bytes.get(header + 26..header + 28) == Some(&[2, 25]) && contains(bytes, BANNER)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(stub: &[u8], linker: [u8; 2], tail: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; 0x200];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x100u32.to_le_bytes());
        b[0x40..0x40 + stub.len()].copy_from_slice(stub);
        b[0x100..0x104].copy_from_slice(b"PE\0\0");
        b[0x104..0x106].copy_from_slice(&0x14cu16.to_le_bytes());
        b[0x118..0x11a].copy_from_slice(&0x10bu16.to_le_bytes());
        b[0x11a..0x11c].copy_from_slice(&linker);
        b.extend_from_slice(tail);
        b
    }

    fn borland_stub() -> Vec<u8> {
        [&STUB[..], STUB_MESSAGE].concat()
    }

    #[test]
    fn the_borland_stub_or_the_linker_with_its_banner() {
        assert!(is_borland_pe(&image(&borland_stub(), [2, 25], b"")));
        assert!(is_borland_pe(&image(&borland_stub(), [5, 0], b"")));
        assert!(is_borland_pe(&image(&[], [2, 25], BANNER)));
        assert!(!is_borland_pe(&image(&[], [2, 25], b"")));
        assert!(!is_borland_pe(&image(&[], [6, 0], BANNER)));
        let microsoft = b"\x0e\x1f\xba\x0e\x00\xb4\x09\xcd\x21\xb8\x01\x4c\xcd\x21This program cannot be run in DOS mode.\r\r\n$";
        assert!(!is_borland_pe(&image(microsoft, [2, 25], b"")));
    }

    #[test]
    fn only_a_32_bit_x86_pe() {
        let mut amd64 = image(&borland_stub(), [2, 25], b"");
        amd64[0x104..0x106].copy_from_slice(&0x8664u16.to_le_bytes());
        assert!(!is_borland_pe(&amd64));
        let mut pe32plus = image(&borland_stub(), [2, 25], b"");
        pe32plus[0x118..0x11a].copy_from_slice(&0x20bu16.to_le_bytes());
        assert!(!is_borland_pe(&pe32plus));
        assert!(!is_borland_pe(b"MZ"));
        assert!(!is_borland_pe(&[]));
    }
}
