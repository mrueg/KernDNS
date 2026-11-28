//! The parts of Go's `strconv` that `text/template` and `fmt` use:
//! quoting, unquoting, integer and float parsing, float formatting.

use std::fmt::Write as _;

/// `unicode.IsPrint`, approximated: everything but control and format
/// characters, separators other than the ASCII space, surrogates and
/// noncharacters.
pub fn is_print(c: char) -> bool {
    if c == ' ' {
        return true;
    }
    if c.is_control() || c.is_whitespace() {
        return false;
    }
    let u = c as u32;
    !matches!(u,
        0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x180e | 0x200b..=0x200f | 0x2028..=0x202e
        | 0x2060..=0x206f | 0xfeff | 0xfff9..=0xfffb | 0xfffe | 0xffff | 0xe0001 | 0xe0020..=0xe007f)
}

fn quote_with(s: &str, quote: char, ascii_only: bool) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        quote_rune(&mut out, c, quote, ascii_only);
    }
    out.push(quote);
    out
}

fn quote_rune(out: &mut String, c: char, quote: char, ascii_only: bool) {
    if c == quote || c == '\\' {
        out.push('\\');
        out.push(c);
        return;
    }
    if ascii_only {
        if c.is_ascii() && is_print(c) {
            out.push(c);
            return;
        }
    } else if is_print(c) {
        out.push(c);
        return;
    }
    match c {
        '\x07' => out.push_str("\\a"),
        '\x08' => out.push_str("\\b"),
        '\x0c' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\x0b' => out.push_str("\\v"),
        c if (c as u32) < 0x20 || c as u32 == 0x7f => {
            let _ = write!(out, "\\x{:02x}", c as u32);
        }
        c if (c as u32) < 0x10000 => {
            let _ = write!(out, "\\u{:04x}", c as u32);
        }
        c => {
            let _ = write!(out, "\\U{:08x}", c as u32);
        }
    }
}

/// `strconv.Quote`.
pub fn quote(s: &str) -> String {
    quote_with(s, '"', false)
}

/// `strconv.QuoteToASCII`.
pub fn quote_ascii(s: &str) -> String {
    quote_with(s, '"', true)
}

/// `strconv.QuoteRune` (`ascii`: `QuoteRuneToASCII`).
pub fn quote_rune_lit(c: char, ascii: bool) -> String {
    let mut out = String::from("'");
    quote_rune(&mut out, c, '\'', ascii);
    out.push('\'');
    out
}

/// `strconv.CanBackquote`.
pub fn can_backquote(s: &str) -> bool {
    s.chars()
        .all(|c| c != '`' && c != '\u{feff}' && (c == '\t' || !(c < ' ' || c == '\x7f')))
}

/// `strconv.UnquoteChar`: the value of the first (possibly escaped)
/// character of `s`, whether it is a raw byte (`\x`, octal) rather than a
/// rune, and the rest.
pub fn unquote_char(s: &str, quote: char) -> Result<(u32, bool, &str), ()> {
    let mut chars = s.chars();
    let c = chars.next().ok_or(())?;
    if c == quote && (quote == '\'' || quote == '"') {
        return Err(());
    }
    if c != '\\' {
        return Ok((c as u32, false, chars.as_str()));
    }
    let e = chars.next().ok_or(())?;
    let rest = chars.as_str();
    let simple = |v: char| Ok((v as u32, false, rest));
    match e {
        'a' => simple('\x07'),
        'b' => simple('\x08'),
        'f' => simple('\x0c'),
        'n' => simple('\n'),
        'r' => simple('\r'),
        't' => simple('\t'),
        'v' => simple('\x0b'),
        '\\' => simple('\\'),
        '\'' | '"' if e == quote => simple(e),
        'x' | 'u' | 'U' => {
            let n = match e {
                'x' => 2,
                'u' => 4,
                _ => 8,
            };
            if rest.len() < n || !rest.is_char_boundary(n) {
                return Err(());
            }
            let v = u32::from_str_radix(&rest[..n], 16).map_err(|_| ())?;
            if rest[..n].starts_with(['+', '-']) {
                return Err(());
            }
            if e == 'x' {
                return Ok((v, true, &rest[n..]));
            }
            if char::from_u32(v).is_none() {
                return Err(());
            }
            Ok((v, false, &rest[n..]))
        }
        '0'..='7' => {
            let digits = format!("{e}{}", rest.get(..2).ok_or(())?);
            if !digits.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return Err(());
            }
            let v = u32::from_str_radix(&digits, 8).map_err(|_| ())?;
            if v > 255 {
                return Err(());
            }
            Ok((v, true, &rest[2..]))
        }
        _ => Err(()),
    }
}

/// `strconv.Unquote` of a string literal (`"..."` or `` `...` ``). Raw
/// bytes from `\x` and octal escapes that don't form UTF-8 become U+FFFD.
pub fn unquote(s: &str) -> Result<String, ()> {
    let quote = s.chars().next().ok_or(())?;
    if s.len() < 2 || !s.ends_with(quote) {
        return Err(());
    }
    let body = &s[1..s.len() - 1];
    match quote {
        '`' => {
            if body.contains('`') {
                return Err(());
            }
            Ok(body.replace('\r', ""))
        }
        '"' => {
            if body.contains('\n') {
                return Err(());
            }
            let mut buf = Vec::with_capacity(body.len());
            let mut rest = body;
            while !rest.is_empty() {
                let (v, byte, tail) = unquote_char(rest, '"')?;
                rest = tail;
                if byte || v < 0x80 {
                    buf.push(v as u8);
                } else {
                    let c = char::from_u32(v).ok_or(())?;
                    let mut b = [0u8; 4];
                    buf.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
                }
            }
            Ok(String::from_utf8_lossy(&buf).into_owned())
        }
        _ => Err(()),
    }
}

/// Why a number did not parse, like `strconv.NumError.Err`.
#[derive(Debug, Clone, PartialEq)]
pub enum NumErr {
    Syntax,
    Range,
    Base(i64),
    BitSize(i64),
}

impl std::fmt::Display for NumErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NumErr::Syntax => f.write_str("invalid syntax"),
            NumErr::Range => f.write_str("value out of range"),
            NumErr::Base(b) => write!(f, "invalid base {b}"),
            NumErr::BitSize(b) => write!(f, "invalid bit size {b}"),
        }
    }
}

/// `strconv.underscoreOK`.
fn underscore_ok(s: &str) -> bool {
    let b = s.as_bytes();
    let mut saw = b'^';
    let mut i = 0;
    let b = if !b.is_empty() && (b[0] == b'-' || b[0] == b'+') {
        &b[1..]
    } else {
        b
    };
    let mut hex = false;
    if b.len() >= 2 && b[0] == b'0' && matches!(b[1].to_ascii_lowercase(), b'b' | b'o' | b'x') {
        i = 2;
        saw = b'0';
        hex = b[1].eq_ignore_ascii_case(&b'x');
    }
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_digit() || (hex && c.is_ascii_hexdigit()) {
            saw = b'0';
        } else if c == b'_' {
            if saw != b'0' {
                return false;
            }
            saw = b'_';
        } else {
            if saw == b'_' {
                return false;
            }
            saw = b'!';
        }
        i += 1;
    }
    saw != b'_'
}

/// `strconv.ParseUint(s, base, bitSize)`.
pub fn parse_uint(s: &str, base: i64, bits: i64) -> Result<u64, NumErr> {
    if s.is_empty() {
        return Err(NumErr::Syntax);
    }
    let base0 = base == 0;
    let mut digits = s;
    let base: u32 = match base {
        0 => {
            let lower = s.to_ascii_lowercase();
            if s.len() >= 3 && lower.starts_with("0b") {
                digits = &s[2..];
                2
            } else if s.len() >= 3 && lower.starts_with("0o") {
                digits = &s[2..];
                8
            } else if s.len() >= 3 && lower.starts_with("0x") {
                digits = &s[2..];
                16
            } else if let Some(d) = s.strip_prefix('0') {
                digits = d;
                8
            } else {
                10
            }
        }
        2..=36 => base as u32,
        b => return Err(NumErr::Base(b)),
    };
    let bits = match bits {
        0 => 64,
        1..=64 => bits,
        b => return Err(NumErr::BitSize(b)),
    };
    let max: u64 = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    let mut n: u64 = 0;
    let mut underscores = false;
    let mut overflow = false;
    for c in digits.chars() {
        if c == '_' && base0 {
            underscores = true;
            continue;
        }
        let d = c.to_digit(36).ok_or(NumErr::Syntax)?;
        if d >= base {
            return Err(NumErr::Syntax);
        }
        if overflow {
            continue;
        }
        match n.checked_mul(base.into()).and_then(|v| v.checked_add(d.into())) {
            Some(v) if v <= max => n = v,
            _ => overflow = true,
        }
    }
    if underscores && !underscore_ok(s) {
        return Err(NumErr::Syntax);
    }
    if overflow {
        return Err(NumErr::Range);
    }
    Ok(n)
}

/// `strconv.ParseInt(s, 0, 64)`.
pub fn parse_int0(s: &str) -> Result<i64, NumErr> {
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let u = parse_uint(body, 0, 64)?;
    if neg {
        if u > 1 << 63 {
            return Err(NumErr::Range);
        }
        Ok((u as i64).wrapping_neg())
    } else {
        i64::try_from(u).map_err(|_| NumErr::Range)
    }
}

/// `strconv.ParseFloat(s, 64)` for the literals the template lexer
/// produces (decimal and hexadecimal, with underscores).
pub fn parse_float(s: &str) -> Result<f64, NumErr> {
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if body.contains('_') && !underscore_ok(body) {
        return Err(NumErr::Syntax);
    }
    let clean: String = body.chars().filter(|c| *c != '_').collect();
    let lower = clean.to_ascii_lowercase();
    let v = if let Some(h) = lower.strip_prefix("0x") {
        parse_hex_float(h).ok_or(NumErr::Syntax)?
    } else {
        if lower.is_empty()
            || !lower
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'+' | b'-'))
        {
            return Err(NumErr::Syntax);
        }
        let v: f64 = lower.parse().map_err(|_| NumErr::Syntax)?;
        if v.is_infinite() {
            return Err(NumErr::Range);
        }
        v
    };
    Ok(if neg { -v } else { v })
}

fn parse_hex_float(h: &str) -> Option<f64> {
    let (mant, exp) = match h.split_once('p') {
        Some((m, e)) => (m, e.parse::<i32>().ok()?),
        None => (h, 0),
    };
    let (int, frac) = mant.split_once('.').unwrap_or((mant, ""));
    if int.is_empty() && frac.is_empty() {
        return None;
    }
    let mut v = 0f64;
    for c in int.chars() {
        v = v * 16.0 + f64::from(c.to_digit(16)?);
    }
    let mut scale = 1.0 / 16.0;
    for c in frac.chars() {
        v += f64::from(c.to_digit(16)?) * scale;
        scale /= 16.0;
    }
    Some(v * 2f64.powi(exp))
}

/// Decimal digits of `|v|` and the position of the decimal point (`0.d1d2..
/// x 10^dp`), shortest (`prec` `None`) or rounded to `prec` significant
/// digits, with trailing zeros removed.
fn decimal(v: f64, prec: Option<usize>) -> (Vec<u8>, i32) {
    let s = match prec {
        Some(p) => format!("{:.*e}", p.max(1) - 1, v.abs()),
        None => format!("{:e}", v.abs()),
    };
    let (mant, exp) = s.split_once('e').unwrap_or((&s, "0"));
    let mut digits: Vec<u8> = mant.bytes().filter(u8::is_ascii_digit).collect();
    while digits.len() > 1 && digits.last() == Some(&b'0') {
        digits.pop();
    }
    if digits == b"0" {
        return (Vec::new(), 0);
    }
    (digits, exp.parse::<i32>().unwrap_or(0) + 1)
}

fn fmt_e(digits: &[u8], dp: i32, prec: usize, upper: bool) -> String {
    let mut s = String::new();
    s.push(digits.first().map(|d| *d as char).unwrap_or('0'));
    if prec > 0 {
        s.push('.');
        for i in 1..=prec {
            s.push(digits.get(i).map(|d| *d as char).unwrap_or('0'));
        }
    }
    s.push(if upper { 'E' } else { 'e' });
    let exp = if digits.is_empty() { 0 } else { dp - 1 };
    s.push(if exp < 0 { '-' } else { '+' });
    let _ = write!(s, "{:02}", exp.abs());
    s
}

fn fmt_f(digits: &[u8], dp: i32, prec: usize) -> String {
    let mut s = String::new();
    if dp > 0 {
        for i in 0..dp as usize {
            s.push(digits.get(i).map(|d| *d as char).unwrap_or('0'));
        }
    } else {
        s.push('0');
    }
    if prec > 0 {
        s.push('.');
        for i in 0..prec as i32 {
            let j = dp + i;
            s.push(if j < 0 {
                '0'
            } else {
                digits.get(j as usize).map(|d| *d as char).unwrap_or('0')
            });
        }
    }
    s
}

/// `strconv.FormatFloat(v, verb, prec, 64)` (`prec` -1: shortest) for the
/// verbs `e E f g G b x X`.
pub fn format_float(v: f64, verb: char, prec: i32) -> String {
    if v.is_nan() {
        return "NaN".into();
    }
    if v.is_infinite() {
        return if v > 0.0 { "+Inf".into() } else { "-Inf".into() };
    }
    let neg = v.is_sign_negative();
    let body = match verb {
        'b' => {
            let bits = v.to_bits();
            let exp = ((bits >> 52) & 0x7ff) as i64;
            let mut mant = bits & ((1 << 52) - 1);
            let e = if exp == 0 {
                -1074
            } else {
                mant |= 1 << 52;
                exp - 1075
            };
            format!("{mant}p{}{e}", if e >= 0 { "+" } else { "" })
        }
        'x' | 'X' => fmt_x(v.abs(), prec, verb == 'X'),
        'e' | 'E' => {
            if prec < 0 {
                let (d, dp) = decimal(v, None);
                fmt_e(&d, dp, d.len().saturating_sub(1), verb == 'E')
            } else {
                let (d, dp) = decimal(v, Some(prec as usize + 1));
                fmt_e(&d, dp, prec as usize, verb == 'E')
            }
        }
        'f' => {
            if prec < 0 {
                let (d, dp) = decimal(v, None);
                fmt_f(&d, dp, (d.len() as i32 - dp).max(0) as usize)
            } else {
                format!("{:.*}", prec as usize, v.abs())
            }
        }
        _ => {
            // 'g' / 'G'
            let shortest = prec < 0;
            let (d, dp) = if shortest {
                decimal(v, None)
            } else {
                decimal(v, Some(if prec == 0 { 1 } else { prec as usize }))
            };
            let nd = d.len() as i32;
            let mut p = if shortest {
                nd
            } else if prec == 0 {
                1
            } else {
                prec
            };
            let mut eprec = p;
            if eprec > nd && nd >= dp {
                eprec = nd;
            }
            if shortest {
                eprec = 6;
            }
            let exp = dp - 1;
            if d.is_empty() {
                // zero
                return if neg { "-0".into() } else { "0".into() };
            }
            if exp < -4 || exp >= eprec {
                if p > nd {
                    p = nd;
                }
                fmt_e(&d, dp, (p - 1).max(0) as usize, verb == 'G')
            } else {
                if p > dp {
                    p = nd;
                }
                fmt_f(&d, dp, (p - dp).max(0) as usize)
            }
        }
    };
    if neg { format!("-{body}") } else { body }
}

/// `%x` of a float: `0x1.8p+01`.
fn fmt_x(v: f64, prec: i32, upper: bool) -> String {
    let (mut mant, mut exp) = if v == 0.0 {
        (0u64, 0i64)
    } else {
        let bits = v.to_bits();
        let e = ((bits >> 52) & 0x7ff) as i64;
        let m = bits & ((1 << 52) - 1);
        if e == 0 {
            // subnormal: normalize
            let shift = m.leading_zeros() as i64 - 11;
            ((m << shift) & ((1 << 52) - 1) | (1 << 52), -1022 - shift)
        } else {
            (m | (1 << 52), e - 1023)
        }
    };
    // mant has 53 bits with the leading 1 at bit 52; 13 hex digits follow
    let mut frac_digits = 13usize;
    if prec >= 0 && (prec as usize) < 13 {
        let drop = (13 - prec as usize) * 4;
        let half = 1u64 << (drop - 1);
        let rem = mant & ((1u64 << drop) - 1);
        mant >>= drop;
        if rem > half || (rem == half && mant & 1 == 1) {
            mant += 1;
        }
        if mant >> (53 - drop) > 1 {
            mant >>= 1;
            exp += 1;
        }
        frac_digits = prec as usize;
    }
    let lead = if v == 0.0 { 0 } else { 1 };
    let mut frac = if frac_digits == 0 {
        String::new()
    } else {
        format!("{:0w$x}", mant & ((1u64 << (frac_digits * 4)) - 1), w = frac_digits)
    };
    if prec < 0 {
        while frac.ends_with('0') {
            frac.pop();
        }
    } else {
        while frac.len() < prec as usize {
            frac.push('0');
        }
    }
    let mut s = format!("0x{lead}");
    if !frac.is_empty() {
        s.push('.');
        s.push_str(&frac);
    }
    let _ = write!(s, "p{}{:02}", if exp < 0 { '-' } else { '+' }, exp.abs());
    if upper { s.to_ascii_uppercase() } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats() {
        for (v, verb, prec, want) in [
            (1234.5678, 'e', 6, "1.234568e+03"),
            (0.000123, 'E', 6, "1.230000E-04"),
            (100000000.0, 'g', -1, "1e+08"),
            (1.23456, 'g', 3, "1.23"),
            (1e-7, 'G', -1, "1E-07"),
            (1.0, 'g', 3, "1"),
            (100.0, 'g', 3, "100"),
            (1234.5, 'g', 3, "1.23e+03"),
            (123456789.0, 'g', -1, "1.23456789e+08"),
            (100000.0, 'g', -1, "100000"),
            (0.0, 'g', -1, "0"),
            (-0.0, 'g', -1, "-0"),
            (2.5, 'f', 2, "2.50"),
            (1.5, 'x', -1, "0x1.8p+00"),
            (1.0, 'b', -1, "4503599627370496p-52"),
        ] {
            assert_eq!(format_float(v, verb, prec), want, "{v} {verb} {prec}");
        }
    }

    #[test]
    fn ints() {
        assert_eq!(parse_uint("0x1f", 0, 16), Ok(31));
        assert_eq!(parse_uint("1_000", 0, 64), Ok(1000));
        assert_eq!(parse_uint("1__0", 0, 64), Err(NumErr::Syntax));
        assert_eq!(parse_uint("1_0", 10, 64), Err(NumErr::Syntax));
        assert_eq!(parse_uint("300", 10, 8), Err(NumErr::Range));
        assert_eq!(parse_int0("-9223372036854775808"), Ok(i64::MIN));
        assert_eq!(parse_int0("010"), Ok(8));
    }

    #[test]
    fn quoting() {
        assert_eq!(quote("a\"b\\\n\x01é\u{200b}"), "\"a\\\"b\\\\\\n\\x01é\\u200b\"");
        assert_eq!(unquote(r#""a\tb\x41é""#), Ok("a\tbAé".into()));
        assert_eq!(unquote("`a\r\nb`"), Ok("a\nb".into()));
        assert!(unquote(r#""\q""#).is_err());
    }
}
