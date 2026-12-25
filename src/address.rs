//! Syntax shared by client-side address selection and range validation.
//! Ghidra remains responsible for checking address spaces and numeric bounds.

/// An address with explicit `0x` components. Equality and order are numeric,
/// independent of padding and letter case: the default space comes first, then
/// named spaces, each by offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct ExplicitAddress<'a> {
    pub space: Option<&'a str>,
    pub offset: Offset,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Offset {
    /// `byte` is the remainder inside an addressable unit wider than one byte.
    Linear {
        unit: u64,
        byte: u8,
    },
    Segmented {
        segment: u16,
        offset: u16,
    },
}

impl<'a> ExplicitAddress<'a> {
    pub fn parse(value: &'a str) -> Option<Self> {
        match Offset::parse(trim(value)) {
            Some(offset) => Some(Self {
                space: None,
                offset,
            }),
            None => Self::parse_qualified(value),
        }
    }

    /// Canonical output always qualifies segmented addresses, so a colon's
    /// first component is a space name even when it looks hexadecimal.
    pub fn parse_canonical(value: &'a str) -> Option<Self> {
        if value.contains(':') {
            Self::parse_qualified(value)
        } else {
            Self::parse(value)
        }
    }

    fn parse_qualified(value: &'a str) -> Option<Self> {
        let (space, offset) = trim(value).split_once(':')?;
        if space.is_empty() || space.chars().any(|c| c <= ' ') {
            return None;
        }
        Some(Self {
            space: Some(space),
            offset: Offset::parse(offset)?,
        })
    }

    /// The offset when it is a plain number, without a segment or byte remainder
    /// whose meaning depends on the address space.
    pub fn flat_offset(&self) -> Option<u64> {
        match self.offset {
            Offset::Linear { unit, byte: 0 } => Some(unit),
            _ => None,
        }
    }
}

impl Offset {
    fn parse(value: &str) -> Option<Self> {
        if let Some((segment, offset)) = value.split_once(':') {
            return Some(Self::Segmented {
                segment: hex(prefixed(segment)?)?.try_into().ok()?,
                offset: hex(prefixed(offset)?)?.try_into().ok()?,
            });
        }
        let digits = prefixed(value)?;
        let (unit, byte) = digits.split_once('.').unwrap_or((digits, "0"));
        Some(Self::Linear {
            unit: hex(unit)?,
            byte: hex(byte)?.try_into().ok().filter(|&byte| byte <= 7)?,
        })
    }
}

/// Match Java's String.trim(): Unicode whitespace can belong to a space name.
fn trim(value: &str) -> &str {
    value.trim_matches(|c| c <= ' ')
}

fn prefixed(component: &str) -> Option<&str> {
    component
        .strip_prefix("0x")
        .or_else(|| component.strip_prefix("0X"))
}

fn hex(digits: &str) -> Option<u64> {
    // from_str_radix also accepts a leading `+`.
    if !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_addresses_keep_spaces_segments_and_word_remainders() {
        for valid in [
            "0x10",
            "0XABC",
            "overlay:0x1234",
            "0x1234:0x0005",
            "ram:0x1234:0x5",
            "ram:0x10.1",
            "0xbank:0x10",
            "0x1234:0x1:0x2",
        ] {
            assert!(ExplicitAddress::parse(valid).is_some(), "{valid}");
        }
        for invalid in [
            "10",
            "dead",
            "FUN_00401000",
            "ram:1234",
            "overlay::0x1234",
            "0x1234:5",
            "0x",
            "0x-1",
            "0x1:0x2:0x3:0x4",
            "0x1.2.3",
            "ram:0x1.2:0x3",
            "0x10000000000000000",
            "0x10.8",
        ] {
            assert!(ExplicitAddress::parse(invalid).is_none(), "{invalid}");
        }
        let parse = |value| ExplicitAddress::parse(value).unwrap();
        assert_eq!(parse("ram:0X0010.01"), parse("ram:0x10.1"));
        assert_eq!(parse("0x10.0"), parse("0x0010"));
        assert_ne!(parse("ram:0x10"), parse("other:0x10"));
        assert_ne!(parse("0x1234:0x5"), parse("0x5678:0x5"));
    }

    #[test]
    fn canonical_addresses_preserve_hexadecimal_space_names_verbatim() {
        let parse = |value| ExplicitAddress::parse_canonical(value).unwrap();
        assert_eq!(parse("0xAB:0x0005"), parse("0xAB:0X5"));
        assert_ne!(parse("0xAB:0x5"), parse("0xab:0x5"));
        assert_ne!(parse("0x1234:0x5"), parse("0x001234:0x5"));
        assert_ne!(parse("0x1234:0x5"), parse("ram:0x1234:0x5"));
    }

    #[test]
    fn legal_unicode_whitespace_in_space_names_is_preserved() {
        let text = "\u{2002}bank:0x5";
        let address = ExplicitAddress::parse(text).unwrap();
        assert_eq!(address.space, Some("\u{2002}bank"));
        let address = ExplicitAddress::parse_canonical(text).unwrap();
        assert_eq!(address.space, Some("\u{2002}bank"));
        assert_ne!(
            address,
            ExplicitAddress::parse_canonical("bank:0x5").unwrap()
        );
    }
}
