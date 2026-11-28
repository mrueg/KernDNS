//! Port of Go's `fmt` printing (`print.go`, `format.go`) over [`Value`]:
//! `Sprint`, `Sprintln`, `Sprintf` with Go's verbs, flags and error
//! markers.

use super::data::Ctx;
use super::strconv;
use super::value::{Kind, Ty, Value};

/// What a pointer prints as: KernDNS has no addresses to show.
const FAKE_ADDR: u64 = 0xc000010000;

#[derive(Default, Clone, Copy)]
struct Flags {
    wid_present: bool,
    prec_present: bool,
    minus: bool,
    plus: bool,
    sharp: bool,
    space: bool,
    zero: bool,
    plus_v: bool,
    sharp_v: bool,
    wid: usize,
    prec: usize,
}

pub(super) struct Printer<'c, 'd, 'a> {
    ctx: &'c Ctx<'d, 'a>,
    buf: String,
    f: Flags,
    erroring: bool,
}

const LDIGITS: &[u8] = b"0123456789abcdefx";
const UDIGITS: &[u8] = b"0123456789ABCDEFX";

fn is_string(v: &Value) -> bool {
    matches!(v, Value::Str(_))
}

impl<'c, 'd, 'a> Printer<'c, 'd, 'a> {
    pub fn new(ctx: &'c Ctx<'d, 'a>) -> Self {
        Printer {
            ctx,
            buf: String::new(),
            f: Flags::default(),
            erroring: false,
        }
    }

    /// `fmt.Sprint`.
    pub fn sprint(mut self, args: &[Value]) -> String {
        let mut prev_string = false;
        for (i, a) in args.iter().enumerate() {
            let s = is_string(a);
            if i > 0 && !s && !prev_string {
                self.buf.push(' ');
            }
            self.print_arg(a, 'v');
            prev_string = s;
        }
        self.buf
    }

    /// `fmt.Sprintln`.
    pub fn sprintln(mut self, args: &[Value]) -> String {
        for (i, a) in args.iter().enumerate() {
            if i > 0 {
                self.buf.push(' ');
            }
            self.print_arg(a, 'v');
        }
        self.buf.push('\n');
        self.buf
    }

    // ------------------------------------------------------------- format.go

    fn write_padding(&mut self, n: isize) {
        if n <= 0 {
            return;
        }
        let c = if self.f.zero && !self.f.minus { '0' } else { ' ' };
        for _ in 0..n {
            self.buf.push(c);
        }
    }

    fn pad(&mut self, s: &str) {
        if !self.f.wid_present || self.f.wid == 0 {
            self.buf.push_str(s);
            return;
        }
        let width = self.f.wid as isize - s.chars().count() as isize;
        if !self.f.minus {
            self.write_padding(width);
            self.buf.push_str(s);
        } else {
            self.buf.push_str(s);
            self.write_padding(width);
        }
    }

    fn fmt_boolean(&mut self, v: bool) {
        self.pad(if v { "true" } else { "false" });
    }

    fn fmt_unicode(&mut self, u: u64) {
        let mut prec = 4;
        if self.f.prec_present && self.f.prec > 4 {
            prec = self.f.prec;
        }
        let mut s = format!("{u:X}");
        while s.len() < prec {
            s.insert(0, '0');
        }
        let mut out = format!("U+{s}");
        if self.f.sharp
            && let Some(c) = u32::try_from(u).ok().and_then(char::from_u32)
            && strconv::is_print(c)
        {
            out.push_str(&format!(" '{c}'"));
        }
        let old = self.f.zero;
        self.f.zero = false;
        self.pad(&out);
        self.f.zero = old;
    }

    fn fmt_integer(&mut self, u: u64, base: u32, signed: bool, verb: char, digits: &[u8]) {
        let negative = signed && (u as i64) < 0;
        let mut u = if negative { (u as i64).unsigned_abs() } else { u };
        let mut prec = 0usize;
        if self.f.prec_present {
            prec = self.f.prec;
            if prec == 0 && u == 0 {
                let old = self.f.zero;
                self.f.zero = false;
                self.write_padding(self.f.wid as isize);
                self.f.zero = old;
                return;
            }
        } else if self.f.zero && !self.f.minus && self.f.wid_present {
            prec = self.f.wid;
            if negative || self.f.plus || self.f.space {
                prec = prec.saturating_sub(1);
            }
        }
        let mut buf: Vec<u8> = Vec::new();
        let b = u64::from(base);
        while u >= b {
            buf.push(digits[(u % b) as usize]);
            u /= b;
        }
        buf.push(digits[u as usize]);
        while buf.len() < prec {
            buf.push(b'0');
        }
        if self.f.sharp {
            match base {
                2 => buf.extend_from_slice(b"b0"),
                8 => {
                    if buf.last() != Some(&b'0') {
                        buf.push(b'0');
                    }
                }
                16 => {
                    buf.push(digits[16]);
                    buf.push(b'0');
                }
                _ => {}
            }
        }
        if verb == 'O' {
            buf.extend_from_slice(b"o0");
        }
        if negative {
            buf.push(b'-');
        } else if self.f.plus {
            buf.push(b'+');
        } else if self.f.space {
            buf.push(b' ');
        }
        buf.reverse();
        let s = String::from_utf8_lossy(&buf).into_owned();
        let old = self.f.zero;
        self.f.zero = false;
        self.pad(&s);
        self.f.zero = old;
    }

    fn truncate<'s>(&self, s: &'s str) -> &'s str {
        if self.f.prec_present {
            let mut n = self.f.prec;
            for (i, _) in s.char_indices() {
                if n == 0 {
                    return &s[..i];
                }
                n -= 1;
            }
        }
        s
    }

    fn fmt_s(&mut self, s: &str) {
        let s = self.truncate(s).to_string();
        self.pad(&s);
    }

    fn fmt_sbx(&mut self, b: &[u8], digits: &[u8]) {
        let mut length = b.len();
        if self.f.prec_present && self.f.prec < length {
            length = self.f.prec;
        }
        let mut width = 2 * length;
        if width > 0 {
            if self.f.space {
                if self.f.sharp {
                    width *= 2;
                }
                width += length - 1;
            } else if self.f.sharp {
                width += 2;
            }
        } else {
            if self.f.wid_present {
                self.write_padding(self.f.wid as isize);
            }
            return;
        }
        if self.f.wid_present && self.f.wid > width && !self.f.minus {
            self.write_padding((self.f.wid - width) as isize);
        }
        let mut out = String::new();
        if self.f.sharp {
            out.push('0');
            out.push(digits[16] as char);
        }
        for (i, c) in b.iter().take(length).enumerate() {
            if self.f.space && i > 0 {
                out.push(' ');
                if self.f.sharp {
                    out.push('0');
                    out.push(digits[16] as char);
                }
            }
            out.push(digits[(c >> 4) as usize] as char);
            out.push(digits[(c & 0xf) as usize] as char);
        }
        self.buf.push_str(&out);
        if self.f.wid_present && self.f.wid > width && self.f.minus {
            self.write_padding((self.f.wid - width) as isize);
        }
    }

    fn fmt_q(&mut self, s: &str) {
        let s = self.truncate(s).to_string();
        if self.f.sharp && strconv::can_backquote(&s) {
            self.pad(&format!("`{s}`"));
            return;
        }
        let q = if self.f.plus {
            strconv::quote_ascii(&s)
        } else {
            strconv::quote(&s)
        };
        self.pad(&q);
    }

    fn rune(c: u64) -> char {
        u32::try_from(c).ok().and_then(char::from_u32).unwrap_or('\u{fffd}')
    }

    fn fmt_c(&mut self, c: u64) {
        let s = Self::rune(c).to_string();
        self.pad(&s);
    }

    fn fmt_qc(&mut self, c: u64) {
        let s = strconv::quote_rune_lit(Self::rune(c), self.f.plus);
        self.pad(&s);
    }

    fn fmt_float_inner(&mut self, v: f64, verb: char, prec: i32) {
        let prec = if self.f.prec_present { self.f.prec as i32 } else { prec };
        let s = strconv::format_float(v, verb, prec);
        let mut num: Vec<u8> = if s.starts_with('-') || s.starts_with('+') {
            s.into_bytes()
        } else {
            let mut n = vec![b'+'];
            n.extend_from_slice(s.as_bytes());
            n
        };
        if self.f.space && num[0] == b'+' && !self.f.plus {
            num[0] = b' ';
        }
        if num.get(1) == Some(&b'I') || num.get(1) == Some(&b'N') {
            let old = self.f.zero;
            self.f.zero = false;
            if num[1] == b'N' && !self.f.space && !self.f.plus {
                num.remove(0);
            }
            let s = String::from_utf8_lossy(&num).into_owned();
            self.pad(&s);
            self.f.zero = old;
            return;
        }
        if self.f.sharp && verb != 'b' {
            let mut digits: i32 = 0;
            if matches!(verb, 'v' | 'g' | 'G' | 'x') {
                digits = prec;
                if digits == -1 {
                    digits = 6;
                }
            }
            let mut tail: Vec<u8> = Vec::new();
            let mut has_dot = false;
            let mut saw_nonzero = false;
            let mut i = 1;
            while i < num.len() {
                match num[i] {
                    b'.' => has_dot = true,
                    b'p' | b'P' => {
                        tail.extend_from_slice(&num[i..]);
                        num.truncate(i);
                        break;
                    }
                    b'e' | b'E' if verb != 'x' && verb != 'X' => {
                        tail.extend_from_slice(&num[i..]);
                        num.truncate(i);
                        break;
                    }
                    c => {
                        if c != b'0' {
                            saw_nonzero = true;
                        }
                        if saw_nonzero {
                            digits -= 1;
                        }
                    }
                }
                i += 1;
            }
            if !has_dot {
                if num.len() == 2 && num[1] == b'0' {
                    digits -= 1;
                }
                num.push(b'.');
            }
            while digits > 0 {
                num.push(b'0');
                digits -= 1;
            }
            num.extend_from_slice(&tail);
        }
        let s = String::from_utf8_lossy(&num).into_owned();
        if self.f.plus || num[0] != b'+' {
            if self.f.zero && !self.f.minus && self.f.wid_present && self.f.wid > num.len() {
                self.buf.push(num[0] as char);
                self.write_padding((self.f.wid - num.len()) as isize);
                self.buf.push_str(&s[1..]);
                return;
            }
            self.pad(&s);
            return;
        }
        self.pad(&s[1..]);
    }

    // -------------------------------------------------------------- print.go

    fn bad_verb(&mut self, v: Option<&Value>, verb: char) {
        self.erroring = true;
        self.buf.push_str("%!");
        self.buf.push(verb);
        self.buf.push('(');
        match v {
            Some(v) if v.is_valid() && !(v.kind() == Kind::Interface && v.is_nil()) => {
                self.buf.push_str(&v.ty().to_string());
                self.buf.push('=');
                self.print_arg(v, 'v');
            }
            _ => self.buf.push_str("<nil>"),
        }
        self.buf.push(')');
        self.erroring = false;
    }

    fn fmt_bool(&mut self, v: &Value, b: bool, verb: char) {
        match verb {
            't' | 'v' => self.fmt_boolean(b),
            _ => self.bad_verb(Some(v), verb),
        }
    }

    fn fmt_0x64(&mut self, v: u64, leading: bool) {
        let sharp = self.f.sharp;
        self.f.sharp = leading;
        self.fmt_integer(v, 16, false, 'v', LDIGITS);
        self.f.sharp = sharp;
    }

    fn fmt_int(&mut self, v: &Value, u: u64, signed: bool, verb: char) {
        match verb {
            'v' => {
                if self.f.sharp_v && !signed {
                    self.fmt_0x64(u, true);
                } else {
                    self.fmt_integer(u, 10, signed, verb, LDIGITS);
                }
            }
            'd' => self.fmt_integer(u, 10, signed, verb, LDIGITS),
            'b' => self.fmt_integer(u, 2, signed, verb, LDIGITS),
            'o' | 'O' => self.fmt_integer(u, 8, signed, verb, LDIGITS),
            'x' => self.fmt_integer(u, 16, signed, verb, LDIGITS),
            'X' => self.fmt_integer(u, 16, signed, verb, UDIGITS),
            'c' => self.fmt_c(if signed && (u as i64) < 0 { u64::MAX } else { u }),
            'q' => self.fmt_qc(if signed && (u as i64) < 0 { u64::MAX } else { u }),
            'U' => self.fmt_unicode(u),
            _ => self.bad_verb(Some(v), verb),
        }
    }

    fn fmt_float(&mut self, v: &Value, f: f64, verb: char) {
        match verb {
            'v' => self.fmt_float_inner(f, 'g', -1),
            'b' | 'g' | 'G' | 'x' | 'X' => self.fmt_float_inner(f, verb, -1),
            'f' | 'e' | 'E' => self.fmt_float_inner(f, verb, 6),
            'F' => self.fmt_float_inner(f, 'f', 6),
            _ => self.bad_verb(Some(v), verb),
        }
    }

    fn fmt_complex(&mut self, v: &Value, re: f64, im: f64, verb: char) {
        match verb {
            'v' | 'b' | 'g' | 'G' | 'x' | 'X' | 'f' | 'F' | 'e' | 'E' => {
                let old = self.f.plus;
                self.buf.push('(');
                self.fmt_float(v, re, verb);
                self.f.plus = true;
                self.fmt_float(v, im, verb);
                self.buf.push_str("i)");
                self.f.plus = old;
            }
            _ => self.bad_verb(Some(v), verb),
        }
    }

    fn fmt_string(&mut self, v: Option<&Value>, s: &str, verb: char) {
        match verb {
            'v' => {
                if self.f.sharp_v {
                    self.fmt_q(s);
                } else {
                    self.fmt_s(s);
                }
            }
            's' => self.fmt_s(s),
            'x' => self.fmt_sbx(s.as_bytes(), LDIGITS),
            'X' => self.fmt_sbx(s.as_bytes(), UDIGITS),
            'q' => self.fmt_q(s),
            _ => {
                let owned;
                let v = match v {
                    Some(v) => v,
                    None => {
                        owned = Value::str(s);
                        &owned
                    }
                };
                self.bad_verb(Some(v), verb)
            }
        }
    }

    fn fmt_bytes(&mut self, v: &Value, b: &[u8], verb: char) {
        match verb {
            'v' | 'd' => {
                if self.f.sharp_v {
                    self.buf.push_str(&v.ty().to_string());
                    if v.is_nil() {
                        self.buf.push_str("(nil)");
                        return;
                    }
                    self.buf.push('{');
                    for (i, c) in b.iter().enumerate() {
                        if i > 0 {
                            self.buf.push_str(", ");
                        }
                        self.fmt_0x64((*c).into(), true);
                    }
                    self.buf.push('}');
                } else {
                    self.buf.push('[');
                    for (i, c) in b.iter().enumerate() {
                        if i > 0 {
                            self.buf.push(' ');
                        }
                        self.fmt_integer((*c).into(), 10, false, verb, LDIGITS);
                    }
                    self.buf.push(']');
                }
            }
            's' => {
                let s = String::from_utf8_lossy(b).into_owned();
                self.fmt_s(&s);
            }
            'x' => self.fmt_sbx(b, LDIGITS),
            'X' => self.fmt_sbx(b, UDIGITS),
            'q' => {
                let s = String::from_utf8_lossy(b).into_owned();
                self.fmt_q(&s);
            }
            _ => self.print_value(v, verb, 0),
        }
    }

    fn fmt_pointer(&mut self, v: &Value, verb: char) {
        let u = if v.is_nil() { 0 } else { FAKE_ADDR };
        match verb {
            'v' => {
                if self.f.sharp_v {
                    self.buf.push('(');
                    self.buf.push_str(&v.ty().to_string());
                    self.buf.push_str(")(");
                    if u == 0 {
                        self.buf.push_str("nil");
                    } else {
                        self.fmt_0x64(u, true);
                    }
                    self.buf.push(')');
                } else if u == 0 {
                    self.pad("<nil>");
                } else {
                    self.fmt_0x64(u, !self.f.sharp);
                }
            }
            'p' => self.fmt_0x64(u, !self.f.sharp),
            'b' | 'o' | 'd' | 'x' | 'X' => self.fmt_int(v, u, false, verb),
            _ => self.bad_verb(Some(v), verb),
        }
    }

    /// `handleMethods`: `String()` for the verbs that use it.
    fn handle_methods(&mut self, v: &Value, verb: char) -> bool {
        if self.erroring || self.f.sharp_v || !matches!(verb, 'v' | 's' | 'x' | 'X' | 'q') {
            return false;
        }
        match self.ctx.stringer(v) {
            Some(s) => {
                self.fmt_string(None, &s, verb);
                true
            }
            None => false,
        }
    }

    /// `printArg`: `v` is an argument as a function receives it.
    pub(super) fn print_arg(&mut self, v: &Value, verb: char) {
        let v = &v.interface();
        if !v.is_valid() || (v.kind() == Kind::Interface && v.is_nil()) {
            match verb {
                'T' | 'v' => self.pad("<nil>"),
                _ => self.bad_verb(None, verb),
            }
            return;
        }
        match verb {
            'T' => {
                let t = v.ty().to_string();
                self.fmt_s(&t);
                return;
            }
            'p' => {
                if matches!(v.kind(), Kind::Ptr | Kind::Map | Kind::Slice | Kind::Func) {
                    self.fmt_pointer(v, 'p');
                } else {
                    self.bad_verb(Some(v), 'p');
                }
                return;
            }
            _ => {}
        }
        match v {
            Value::Bool(b) => self.fmt_bool(v, *b, verb),
            Value::Float(f) => self.fmt_float(v, *f, verb),
            Value::Complex(r, i) => self.fmt_complex(v, *r, *i, verb),
            Value::Int(i, _) => self.fmt_int(v, *i as u64, true, verb),
            Value::Uint(u, _) => self.fmt_int(v, *u, false, verb),
            Value::Str(s) => self.fmt_string(Some(v), s, verb),
            Value::Slice(Ty::Slice(e), s) if **e == Ty::Uint8 => {
                let b = bytes_of(s.as_ref());
                self.fmt_bytes(v, &b, verb);
            }
            _ => {
                if !self.handle_methods(v, verb) {
                    self.print_value(v, verb, 0);
                }
            }
        }
    }

    fn print_value(&mut self, v: &Value, verb: char, depth: usize) {
        if depth > 0 && v.is_valid() && self.handle_methods(&v.interface(), verb) {
            return;
        }
        match v {
            Value::Invalid => {
                if depth == 0 {
                    self.buf.push_str("<invalid reflect.Value>");
                } else if verb == 'v' {
                    self.buf.push_str("<nil>");
                } else {
                    self.bad_verb(None, verb);
                }
            }
            Value::Bool(b) => self.fmt_bool(v, *b, verb),
            Value::Int(i, _) => self.fmt_int(v, *i as u64, true, verb),
            Value::Uint(u, _) => self.fmt_int(v, *u, false, verb),
            Value::Float(f) => self.fmt_float(v, *f, verb),
            Value::Complex(r, i) => self.fmt_complex(v, *r, *i, verb),
            Value::Str(s) => self.fmt_string(Some(v), s, verb),
            Value::Map(t, m) => {
                if self.f.sharp_v {
                    self.buf.push_str(&t.to_string());
                    if m.is_none() {
                        self.buf.push_str("(nil)");
                        return;
                    }
                    self.buf.push('{');
                } else {
                    self.buf.push_str("map[");
                }
                if let Some(m) = m {
                    for (i, (k, e)) in m.iter().enumerate() {
                        if i > 0 {
                            if self.f.sharp_v {
                                self.buf.push_str(", ");
                            } else {
                                self.buf.push(' ');
                            }
                        }
                        self.print_value(&Value::str(k), verb, depth + 1);
                        self.buf.push(':');
                        self.print_value(e, verb, depth + 1);
                    }
                }
                self.buf.push(if self.f.sharp_v { '}' } else { ']' });
            }
            Value::Struct(o, _) => {
                if self.f.sharp_v {
                    self.buf.push_str(&o.type_name());
                }
                self.buf.push('{');
                for (i, (name, fv)) in self.ctx.fields(o).into_iter().enumerate() {
                    if i > 0 {
                        if self.f.sharp_v {
                            self.buf.push_str(", ");
                        } else {
                            self.buf.push(' ');
                        }
                    }
                    if self.f.plus_v || self.f.sharp_v {
                        self.buf.push_str(name);
                        self.buf.push(':');
                    }
                    self.print_value(&fv, verb, depth + 1);
                }
                self.buf.push('}');
            }
            Value::Iface(t, inner) => match inner {
                None => {
                    if self.f.sharp_v {
                        self.buf.push_str(&t.to_string());
                        self.buf.push_str("(nil)");
                    } else {
                        self.buf.push_str("<nil>");
                    }
                }
                Some(e) => self.print_value(e, verb, depth + 1),
            },
            Value::Slice(t, s) => {
                if matches!(verb, 's' | 'q' | 'x' | 'X') && t.elem() == Ty::Uint8 {
                    let b = bytes_of(s.as_ref());
                    self.fmt_bytes(v, &b, verb);
                    return;
                }
                if self.f.sharp_v {
                    self.buf.push_str(&t.to_string());
                    if s.is_none() {
                        self.buf.push_str("(nil)");
                        return;
                    }
                    self.buf.push('{');
                    for (i, e) in s.iter().flat_map(|s| s.iter()).enumerate() {
                        if i > 0 {
                            self.buf.push_str(", ");
                        }
                        self.print_value(e, verb, depth + 1);
                    }
                    self.buf.push('}');
                } else {
                    self.buf.push('[');
                    for (i, e) in s.iter().flat_map(|s| s.iter()).enumerate() {
                        if i > 0 {
                            self.buf.push(' ');
                        }
                        self.print_value(e, verb, depth + 1);
                    }
                    self.buf.push(']');
                }
            }
            Value::Ptr(_, Some(o)) if depth == 0 => {
                self.buf.push('&');
                self.print_value(&Value::Struct(o.clone(), true), verb, depth + 1);
            }
            Value::Ptr(..) | Value::Func(..) => self.fmt_pointer(v, verb),
        }
    }

    /// `fmt.Sprintf`.
    pub fn sprintf(mut self, format: &str, a: &[Value]) -> String {
        let fb = format.as_bytes();
        let end = fb.len();
        let mut arg_num = 0usize;
        let mut after_index;
        let mut reordered = false;
        let mut i = 0;
        'outer: while i < end {
            let mut good_arg_num = true;
            let lasti = i;
            while i < end && fb[i] != b'%' {
                i += 1;
            }
            if i > lasti {
                self.buf.push_str(&format[lasti..i]);
            }
            if i >= end {
                break;
            }
            i += 1;
            self.f = Flags::default();
            while i < end {
                let c = fb[i];
                match c {
                    b'#' => self.f.sharp = true,
                    b'0' => self.f.zero = true,
                    b'+' => self.f.plus = true,
                    b'-' => self.f.minus = true,
                    b' ' => self.f.space = true,
                    _ => {
                        if c.is_ascii_lowercase() && arg_num < a.len() {
                            if c == b'v' {
                                self.f.sharp_v = self.f.sharp;
                                self.f.sharp = false;
                                self.f.plus_v = self.f.plus;
                                self.f.plus = false;
                            }
                            self.print_arg(&a[arg_num], c as char);
                            arg_num += 1;
                            i += 1;
                            continue 'outer;
                        }
                        break;
                    }
                }
                i += 1;
            }
            // argument index
            (arg_num, i, after_index) = self.arg_number(arg_num, format, i, a.len(), &mut good_arg_num, &mut reordered);
            if i < end && fb[i] == b'*' {
                i += 1;
                let (n, ok, na) = int_from_arg(a, arg_num);
                arg_num = na;
                self.f.wid_present = ok;
                if !ok {
                    self.buf.push_str("%!(BADWIDTH)");
                }
                if n < 0 {
                    self.f.wid = n.unsigned_abs() as usize;
                    self.f.minus = true;
                    self.f.zero = false;
                } else {
                    self.f.wid = n as usize;
                }
                after_index = false;
            } else {
                let (n, ok, ni) = parsenum(fb, i, end);
                self.f.wid = n;
                self.f.wid_present = ok;
                i = ni;
                if after_index && ok {
                    good_arg_num = false;
                }
            }
            if i + 1 < end && fb[i] == b'.' {
                i += 1;
                if after_index {
                    good_arg_num = false;
                }
                (arg_num, i, after_index) =
                    self.arg_number(arg_num, format, i, a.len(), &mut good_arg_num, &mut reordered);
                if i < end && fb[i] == b'*' {
                    i += 1;
                    let (n, ok, na) = int_from_arg(a, arg_num);
                    arg_num = na;
                    self.f.prec_present = ok;
                    self.f.prec = n.max(0) as usize;
                    if n < 0 {
                        self.f.prec_present = false;
                    }
                    if !ok {
                        self.buf.push_str("%!(BADPREC)");
                    }
                    after_index = false;
                } else {
                    let (n, ok, ni) = parsenum(fb, i, end);
                    self.f.prec = n;
                    self.f.prec_present = true;
                    if !ok {
                        self.f.prec = 0;
                    }
                    i = ni;
                }
            }
            if !after_index {
                (arg_num, i, _) = self.arg_number(arg_num, format, i, a.len(), &mut good_arg_num, &mut reordered);
            }
            if i >= end {
                self.buf.push_str("%!(NOVERB)");
                break;
            }
            let verb = format[i..].chars().next().unwrap_or('?');
            i += verb.len_utf8();
            match verb {
                '%' => self.buf.push('%'),
                _ if !good_arg_num => {
                    self.buf.push_str("%!");
                    self.buf.push(verb);
                    self.buf.push_str("(BADINDEX)");
                }
                _ if arg_num >= a.len() => {
                    self.buf.push_str("%!");
                    self.buf.push(verb);
                    self.buf.push_str("(MISSING)");
                }
                _ => {
                    if verb == 'v' || verb == 'w' {
                        self.f.sharp_v = self.f.sharp;
                        self.f.sharp = false;
                        self.f.plus_v = self.f.plus;
                        self.f.plus = false;
                    }
                    self.print_arg(&a[arg_num], verb);
                    arg_num += 1;
                }
            }
        }
        if !reordered && arg_num < a.len() {
            self.f = Flags::default();
            self.buf.push_str("%!(EXTRA ");
            for (i, arg) in a[arg_num..].iter().enumerate() {
                if i > 0 {
                    self.buf.push_str(", ");
                }
                let arg = arg.interface();
                if !arg.is_valid() || (arg.kind() == Kind::Interface && arg.is_nil()) {
                    self.buf.push_str("<nil>");
                } else {
                    self.buf.push_str(&arg.ty().to_string());
                    self.buf.push('=');
                    self.print_arg(&arg, 'v');
                }
            }
            self.buf.push(')');
        }
        self.buf
    }

    fn arg_number(
        &mut self,
        arg_num: usize,
        format: &str,
        i: usize,
        num_args: usize,
        good: &mut bool,
        reordered: &mut bool,
    ) -> (usize, usize, bool) {
        let fb = format.as_bytes();
        if fb.len() <= i || fb[i] != b'[' {
            return (arg_num, i, false);
        }
        *reordered = true;
        let (index, wid, ok) = parse_arg_number(&fb[i..]);
        if ok && index < num_args {
            return (index, i + wid, true);
        }
        *good = false;
        (arg_num, i + wid, ok)
    }
}

fn bytes_of(s: Option<&super::value::SliceV>) -> Vec<u8> {
    s.iter()
        .flat_map(|s| s.iter())
        .map(|v| match v {
            Value::Uint(u, _) => *u as u8,
            _ => 0,
        })
        .collect()
}

fn too_large(x: i64) -> bool {
    const MAX: i64 = 1_000_000;
    !(-MAX..=MAX).contains(&x)
}

fn parsenum(s: &[u8], start: usize, end: usize) -> (usize, bool, usize) {
    if start >= end {
        return (0, false, end);
    }
    let mut num: i64 = 0;
    let mut is_num = false;
    let mut i = start;
    while i < end && s[i].is_ascii_digit() {
        if too_large(num) {
            return (0, false, end);
        }
        num = num * 10 + i64::from(s[i] - b'0');
        is_num = true;
        i += 1;
    }
    (num as usize, is_num, i)
}

fn parse_arg_number(format: &[u8]) -> (usize, usize, bool) {
    if format.len() < 3 {
        return (0, 1, false);
    }
    for i in 1..format.len() {
        if format[i] == b']' {
            let (width, ok, newi) = parsenum(format, 1, i);
            if !ok || newi != i {
                return (0, i + 1, false);
            }
            return (width.wrapping_sub(1), i + 1, true);
        }
    }
    (0, 1, false)
}

fn int_from_arg(a: &[Value], arg_num: usize) -> (i64, bool, usize) {
    let mut new = arg_num;
    let mut num = 0i64;
    let mut ok = false;
    if arg_num < a.len() {
        match a[arg_num].interface() {
            Value::Int(n, _) => {
                num = n;
                ok = true;
            }
            Value::Uint(u, _) if i64::try_from(u).is_ok() => {
                num = u as i64;
                ok = true;
            }
            _ => {}
        }
        new = arg_num + 1;
        if too_large(num) {
            num = 0;
            ok = false;
        }
    }
    (num, ok, new)
}

/// What `{{ x }}` prints (`printableValue` + `fmt.Fprint`), or `None` if
/// the value can't be printed.
pub(super) fn print_action(ctx: &Ctx<'_, '_>, v: Value) -> Option<String> {
    let mut v = v;
    if v.kind() == Kind::Ptr {
        v = super::value::indirect(v).0;
    }
    if !v.is_valid() {
        return Some("<no value>".into());
    }
    if let Value::Struct(o, true) = &v
        && !super::data::is_stringer(&v.ty())
        && super::data::is_stringer(&Ty::ptr(o.ty()))
    {
        v = Value::Ptr(Ty::ptr(o.ty()), Some(o.clone()));
    }
    if v.kind() == Kind::Func {
        return None;
    }
    Some(Printer::new(ctx).sprint(&[v]))
}
