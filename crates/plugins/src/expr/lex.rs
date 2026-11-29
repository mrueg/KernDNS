//! expr-lang's lexer (`parser/lexer`).

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Tok {
    Ident(String),
    /// The number as written; the parser converts it.
    Number(String),
    Str(String),
    Bytes(Vec<u8>),
    Op(String),
    Bracket(char),
    Eof,
}

impl Tok {
    pub(super) fn is_op(&self, s: &str) -> bool {
        matches!(self, Tok::Op(o) if o == s)
    }

    pub(super) fn is_bracket(&self, c: char) -> bool {
        matches!(self, Tok::Bracket(b) if *b == c)
    }
}

impl std::fmt::Display for Tok {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Tok::Ident(s) => write!(f, "Identifier({s:?})"),
            Tok::Number(s) => write!(f, "Number({s:?})"),
            Tok::Str(s) => write!(f, "String({s:?})"),
            Tok::Bytes(_) => f.write_str("Bytes"),
            Tok::Op(s) => write!(f, "Operator({s:?})"),
            Tok::Bracket(c) => write!(f, "Bracket(\"{c}\")"),
            Tok::Eof => f.write_str("EOF"),
        }
    }
}

fn is_alpha(c: char) -> bool {
    c == '_' || c == '$' || c.is_alphabetic()
}

/// `utils.IsAlphaNumeric`: letters, `_`, `$` and digits (Go's is Nd
/// only; `is_numeric` also takes the few Nl/No characters).
pub(super) fn is_alnum(c: char) -> bool {
    is_alpha(c) || c.is_numeric()
}

struct Lexer<'s> {
    src: &'s str,
    pos: usize,
    out: Vec<Tok>,
}

pub(super) fn lex(src: &str) -> Result<Vec<Tok>, String> {
    let mut l = Lexer {
        src,
        pos: 0,
        out: Vec::new(),
    };
    l.run()?;
    l.out.push(Tok::Eof);
    Ok(l.out)
}

impl Lexer<'_> {
    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn peek_at(&self, n: usize) -> Option<char> {
        self.src[self.pos..].chars().nth(n)
    }

    fn next(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn accept(&mut self, valid: &str) -> bool {
        match self.peek() {
            Some(c) if valid.contains(c) => {
                self.pos += c.len_utf8();
                true
            }
            _ => false,
        }
    }

    fn accept_run(&mut self, valid: &str) {
        while self.accept(valid) {}
    }

    fn run(&mut self) -> Result<(), String> {
        while let Some(c) = self.peek() {
            let start = self.pos;
            if c.is_whitespace() {
                self.next();
            } else if c == '\'' || c == '"' {
                self.next();
                let body = self.scan_string(c)?;
                self.out.push(Tok::Str(unescape(&body)?));
            } else if c == '`' {
                self.next();
                self.raw_string()?;
            } else if (c == 'b' || c == 'B') && matches!(self.peek_at(1), Some('\'' | '"')) {
                self.next();
                let q = self.next().expect("quote");
                let body = self.scan_string(q)?;
                self.out.push(Tok::Bytes(unescape_bytes(&body)?));
            } else if c.is_ascii_digit() {
                self.number(start)?;
            } else if c == '?' {
                self.next();
                self.accept(".?");
                self.op(start);
            } else if c == '/' {
                self.next();
                if self.accept("/") {
                    while let Some(c) = self.next() {
                        if c == '\n' {
                            break;
                        }
                    }
                } else if self.accept("*") {
                    loop {
                        match self.next() {
                            None => return Err("unclosed comment".into()),
                            Some('*') if self.accept("/") => break,
                            _ => {}
                        }
                    }
                } else {
                    self.op(start);
                }
            } else if c == '#' {
                self.next();
                self.accept("#");
                self.op(start);
                let id = self.pos;
                while self.peek().is_some_and(is_alnum) {
                    self.next();
                }
                if self.pos > id {
                    self.out.push(Tok::Ident(self.src[id..self.pos].to_string()));
                }
            } else if c == '|' {
                self.next();
                self.accept("|");
                self.op(start);
            } else if c == ':' {
                self.next();
                self.accept(":");
                self.op(start);
            } else if "([{)]}".contains(c) {
                self.next();
                self.out.push(Tok::Bracket(c));
            } else if ",;%+-^".contains(c) {
                self.next();
                self.op(start);
            } else if "&!=*<>".contains(c) {
                self.next();
                self.accept("&=*");
                self.op(start);
            } else if c == '.' {
                self.next();
                if self.peek().is_some_and(|d| d.is_ascii_digit()) {
                    self.number(start)?;
                } else {
                    self.accept(".");
                    self.op(start);
                }
            } else if is_alnum(c) {
                while self.peek().is_some_and(is_alnum) {
                    self.next();
                }
                let w = &self.src[start..self.pos];
                match w {
                    "not" | "in" | "or" | "and" | "matches" | "contains" | "startsWith" | "endsWith" | "let" | "if"
                    | "else" => self.op(start),
                    _ => self.out.push(Tok::Ident(w.to_string())),
                }
            } else {
                return Err(format!("unrecognized character: U+{:04X} '{c}'", c as u32));
            }
        }
        Ok(())
    }

    fn op(&mut self, start: usize) {
        self.out.push(Tok::Op(self.src[start..self.pos].to_string()));
    }

    /// `scanNumber`, from `start` (which may be a leading `.`).
    fn number(&mut self, start: usize) -> Result<(), String> {
        self.pos = start;
        let mut digits = "0123456789_";
        if self.accept("0") {
            if self.accept("xX") {
                digits = "0123456789abcdefABCDEF_";
            } else if self.accept("oO") {
                digits = "01234567_";
            } else if self.accept("bB") {
                digits = "01_";
            }
        }
        self.accept_run(digits);
        let end = self.pos;
        if self.accept(".") {
            if self.peek() == Some('.') {
                self.pos = end;
                self.out.push(Tok::Number(self.src[start..end].to_string()));
                return Ok(());
            }
            self.accept_run(digits);
        }
        if self.accept("eE") {
            self.accept("+-");
            self.accept_run(digits);
        }
        if self.peek().is_some_and(is_alnum) {
            self.next();
            return Err(format!("bad number syntax: {:?}", &self.src[start..self.pos]));
        }
        self.out.push(Tok::Number(self.src[start..self.pos].to_string()));
        Ok(())
    }

    /// `scanString` after the opening quote: the body, escapes checked
    /// the way the lexer does (the quote decides which may be escaped).
    fn scan_string(&mut self, quote: char) -> Result<String, String> {
        let start = self.pos;
        loop {
            match self.next() {
                None | Some('\n') => return Err("literal not terminated".into()),
                Some(c) if c == quote => break,
                Some('\\') => self.scan_escape(quote)?,
                Some(_) => {}
            }
        }
        Ok(self.src[start..self.pos - quote.len_utf8()].to_string())
    }

    fn scan_escape(&mut self, quote: char) -> Result<(), String> {
        let bad = || "invalid char escape".to_string();
        let hex = |l: &mut Self, n: usize| -> Result<(), String> {
            for _ in 0..n {
                match l.peek() {
                    Some(c) if c.is_ascii_hexdigit() => {
                        l.next();
                    }
                    _ => return Err("invalid char escape".into()),
                }
            }
            Ok(())
        };
        match self.next() {
            Some(c) if "abfnrtv\\".contains(c) || c == quote => Ok(()),
            Some('0'..='7') => {
                for _ in 0..2 {
                    match self.peek() {
                        Some('0'..='7') => {
                            self.next();
                        }
                        _ => return Err(bad()),
                    }
                }
                Ok(())
            }
            Some('x') => hex(self, 2),
            Some('u') if self.peek() == Some('{') => {
                self.next();
                let mut n = 0;
                while self.peek() != Some('}') {
                    if !self.peek().is_some_and(|c| c.is_ascii_hexdigit()) || n >= 6 {
                        return Err(bad());
                    }
                    self.next();
                    n += 1;
                }
                if n == 0 {
                    return Err(bad());
                }
                self.next();
                Ok(())
            }
            Some('u') => hex(self, 4),
            Some('U') => hex(self, 8),
            _ => Err(bad()),
        }
    }

    /// A `` `raw` `` string; a doubled backtick is a backtick.
    fn raw_string(&mut self) -> Result<(), String> {
        let mut s = String::new();
        loop {
            match self.next() {
                None => return Err("literal not terminated".into()),
                Some('`') if self.peek() == Some('`') => {
                    self.next();
                    s.push('`');
                }
                Some('`') => break,
                Some(c) => s.push(c),
            }
        }
        self.out.push(Tok::Str(s));
        Ok(())
    }
}

fn unhex(c: u8) -> Option<u32> {
    (c as char).to_digit(16)
}

/// `unescape`: Go's string unquoting rules of expr-lang (`\r\n` and `\r`
/// become `\n`); `\x`, `\u` and octal escapes are code points.
fn unescape(body: &str) -> Result<String, String> {
    let v = body.replace("\r\n", "\n").replace('\r', "\n");
    let b = v.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut i = 0;
    let err = || "unable to unescape string".to_string();
    while i < b.len() {
        if b[i] != b'\\' {
            let c = v[i..].chars().next().expect("char");
            out.push(c);
            i += c.len_utf8();
            continue;
        }
        let c = *b.get(i + 1).ok_or_else(err)?;
        i += 2;
        let simple = match c {
            b'a' => Some('\x07'),
            b'b' => Some('\x08'),
            b'f' => Some('\x0c'),
            b'n' => Some('\n'),
            b'r' => Some('\r'),
            b't' => Some('\t'),
            b'v' => Some('\x0b'),
            b'\\' => Some('\\'),
            b'\'' => Some('\''),
            b'"' => Some('"'),
            b'`' => Some('`'),
            b'?' => Some('?'),
            _ => None,
        };
        if let Some(s) = simple {
            out.push(s);
            continue;
        }
        let cp = match c {
            b'u' if b.get(i) == Some(&b'{') => {
                i += 1;
                let mut v = 0u32;
                let mut n = 0;
                while i < b.len() && b[i] != b'}' {
                    let x = unhex(b[i]).ok_or_else(err)?;
                    if n >= 6 {
                        return Err(err());
                    }
                    v = v << 4 | x;
                    i += 1;
                    n += 1;
                }
                if i >= b.len() || n == 0 {
                    return Err(err());
                }
                i += 1;
                v
            }
            b'x' | b'X' | b'u' | b'U' => {
                let n = match c {
                    b'x' | b'X' => 2,
                    b'u' => 4,
                    _ => 8,
                };
                if b.len() < i + n {
                    return Err(err());
                }
                // a Go rune (int32): `\Uffffffff` overflows to -1, a bad rune
                let mut v = 0i32;
                for j in 0..n {
                    v = v.wrapping_shl(4) | unhex(b[i + j]).ok_or_else(err)? as i32;
                }
                i += n;
                if v < 0 {
                    out.push('\u{fffd}');
                    continue;
                }
                v as u32
            }
            b'0'..=b'3' => {
                if b.len() < i + 2 {
                    return Err("unable to unescape octal sequence in string".into());
                }
                let mut v = u32::from(c - b'0');
                for j in 0..2 {
                    let x = b[i + j];
                    if !(b'0'..=b'7').contains(&x) {
                        return Err("unable to unescape octal sequence in string".into());
                    }
                    v = v * 8 + u32::from(x - b'0');
                }
                i += 2;
                v
            }
            _ => return Err(err()),
        };
        if cp > 0x10FFFF {
            return Err(err());
        }
        // utf8.EncodeRune writes U+FFFD for surrogates
        out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
    }
    Ok(out)
}

/// `unescapeBytes`: like [`unescape`], but `\x` and octal escapes are bytes.
fn unescape_bytes(body: &str) -> Result<Vec<u8>, String> {
    let v = body.replace("\r\n", "\n").replace('\r', "\n");
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    let err = || "unable to unescape string".to_string();
    while i < b.len() {
        if b[i] != b'\\' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let c = *b.get(i + 1).ok_or_else(err)?;
        i += 2;
        let byte = match c {
            b'a' => 7,
            b'b' => 8,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 0x0b,
            b'\\' | b'\'' | b'"' | b'`' | b'?' => c,
            b'x' | b'X' => {
                if b.len() < i + 2 {
                    return Err(err());
                }
                let v = unhex(b[i]).ok_or_else(err)? << 4 | unhex(b[i + 1]).ok_or_else(err)?;
                i += 2;
                v as u8
            }
            b'0'..=b'3' => {
                if b.len() < i + 2 || !(b'0'..=b'7').contains(&b[i]) || !(b'0'..=b'7').contains(&b[i + 1]) {
                    return Err("unable to unescape octal sequence in string".into());
                }
                let v = u32::from(c - b'0') * 64 + u32::from(b[i] - b'0') * 8 + u32::from(b[i + 1] - b'0');
                i += 2;
                if v > 255 {
                    return Err(err());
                }
                v as u8
            }
            _ => return Err(err()),
        };
        out.push(byte);
    }
    Ok(out)
}
