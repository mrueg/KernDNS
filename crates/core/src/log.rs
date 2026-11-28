//! Logging in CoreDNS's format: `[LEVEL] plugin/<name>: message` on stdout.
//!
//! CoreDNS writes logs to stdout with this prefix and people grep for it, so
//! we keep the format instead of using `tracing`'s default output.
//!
//! With `-log-format=json` ([`set_format`]) every record is instead one line
//! of JSON the way CoreDNS's `plugin/pkg/log` writes it through Go's
//! `slog.JSONHandler`: `{"time":...,"level":...,"msg":...}`, plus
//! `"plugin":"<name>"` for a plugin's log and typed fields for the `log`
//! plugin's query records ([`info_attrs`]). Text mode costs one relaxed
//! atomic load per record.

use std::fmt::Write as _;
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static DEBUG: AtomicBool = AtomicBool::new(false);
static JSON: AtomicBool = AtomicBool::new(false);

/// Enable `[DEBUG]` output (set by the `debug` plugin).
pub fn set_debug(on: bool) {
    DEBUG.store(on, Ordering::Relaxed);
}

pub fn debug_enabled() -> bool {
    DEBUG.load(Ordering::Relaxed)
}

/// Select `text` (the default) or `json` logging for the process, like
/// CoreDNS's `log.Configure`; the error text is CoreDNS's.
pub fn set_format(format: &str) -> Result<(), String> {
    match format {
        "text" => JSON.store(false, Ordering::Relaxed),
        "json" => JSON.store(true, Ordering::Relaxed),
        _ => return Err(format!("unknown log format {format:?}: expected text or json")),
    }
    Ok(())
}

/// Whether JSON logging is on (CoreDNS's `log.IsJSON`).
pub fn is_json() -> bool {
    JSON.load(Ordering::Relaxed)
}

#[doc(hidden)]
pub fn emit(level: &str, plugin: Option<&str>, msg: std::fmt::Arguments<'_>) {
    if is_json() {
        let msg = msg.to_string();
        let attrs = plugin.map(|p| ("plugin", Value::Str(p)));
        write_json(&mut std::io::stdout().lock(), level, &msg, attrs.as_slice());
        return;
    }
    let mut out = std::io::stdout().lock();
    let _ = match plugin {
        Some(p) => writeln!(out, "[{level}] plugin/{p}: {msg}"),
        None => writeln!(out, "[{level}] {msg}"),
    };
}

/// A typed field of a JSON record.
#[derive(Debug, Clone, Copy)]
pub enum Value<'a> {
    Str(&'a str),
    Int(i64),
    Float(f64),
    Bool(bool),
    Null,
}

/// `msg` with typed fields in JSON mode; in text mode just `[INFO] msg`,
/// like CoreDNS's `log.InfoAttrs`.
pub fn info_attrs(msg: &str, attrs: &[(&str, Value<'_>)]) {
    if is_json() {
        write_json(&mut std::io::stdout().lock(), "INFO", msg, attrs);
    } else {
        emit("INFO", None, format_args!("{msg}"));
    }
}

/// A line the way Go's standard `log.Print` writes it: as is in text mode,
/// an INFO record with that text in JSON mode (CoreDNS routes the standard
/// logger through its JSON backend).
pub fn print(msg: std::fmt::Arguments<'_>) {
    if is_json() {
        let msg = msg.to_string();
        write_json(&mut std::io::stdout().lock(), "INFO", msg.trim_end_matches('\n'), &[]);
    } else {
        let _ = writeln!(std::io::stdout().lock(), "{msg}");
    }
}

static FATAL_STDOUT: AtomicBool = AtomicBool::new(false);

/// Send [`fatal`] errors to stdout, the process log: `mustLogFatal` only
/// switches to stderr if the process isn't an upgrade, whose user may be
/// gone.
pub fn set_fatal_stdout(on: bool) {
    FATAL_STDOUT.store(on, Ordering::Relaxed);
}

/// A startup error on stderr, like CoreDNS's `mustLogFatal`: the bare
/// message in text mode, a `FATAL` record in JSON mode.
pub fn fatal(msg: &str) {
    if FATAL_STDOUT.load(Ordering::Relaxed) {
        if is_json() {
            write_json(&mut std::io::stdout().lock(), "FATAL", msg, &[]);
        } else {
            let _ = writeln!(std::io::stdout().lock(), "{msg}");
        }
        return;
    }
    if is_json() {
        write_json(&mut std::io::stderr().lock(), "FATAL", msg, &[]);
    } else {
        eprintln!("{msg}");
    }
}

fn write_json(out: &mut impl Write, level: &str, msg: &str, attrs: &[(&str, Value<'_>)]) {
    let now = SystemTime::now();
    let secs = now.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let line = json_record(now, local_offset(secs), level, msg, attrs);
    // one write per record, so concurrent records don't interleave
    let _ = out.write_all(line.as_bytes());
}

/// One JSON record with its newline, as `slog.JSONHandler` writes it:
/// `time` (RFC 3339 with nanoseconds, in the local zone), `level` (`WARNING`
/// is slog's `WARN`), `msg`, then `attrs` in order.
pub fn json_record(now: SystemTime, offset: i32, level: &str, msg: &str, attrs: &[(&str, Value<'_>)]) -> String {
    let mut out = String::with_capacity(64 + msg.len() + attrs.len() * 24);
    out.push_str("{\"time\":\"");
    rfc3339_nano(&mut out, now, offset);
    out.push_str("\",\"level\":\"");
    out.push_str(if level == "WARNING" { "WARN" } else { level });
    out.push_str("\",\"msg\":");
    json_string(&mut out, msg);
    for (k, v) in attrs {
        out.push(',');
        json_string(&mut out, k);
        out.push(':');
        match v {
            Value::Str(s) => json_string(&mut out, s),
            Value::Int(i) => {
                let _ = write!(out, "{i}");
            }
            Value::Float(f) => json_float(&mut out, *f),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Null => out.push_str("null"),
        }
    }
    out.push_str("}\n");
    out
}

/// The local zone's UTC offset in seconds at `secs`, as Go's `time.Local`
/// sees it (`TZ`, else /etc/localtime).
fn local_offset(secs: i64) -> i32 {
    #[cfg(unix)]
    {
        let t = secs as libc::time_t;
        // SAFETY: localtime_r only writes the tm we pass it.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if !unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
            return tm.tm_gmtoff as i32;
        }
    }
    let _ = secs;
    0
}

/// Go's `time.RFC3339Nano`: trailing zeros of the fraction dropped, `Z`
/// for UTC, the offset's seconds dropped.
fn rfc3339_nano(out: &mut String, t: SystemTime, offset: i32) {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let local = d.as_secs() as i64 + offset as i64;
    let (days, sod) = (local.div_euclid(86_400), local.rem_euclid(86_400));
    // civil_from_days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let _ = write!(
        out,
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        sod / 3600,
        sod / 60 % 60,
        sod % 60
    );
    let nanos = d.subsec_nanos();
    if nanos != 0 {
        let frac = format!("{nanos:09}");
        out.push('.');
        out.push_str(frac.trim_end_matches('0'));
    }
    if offset == 0 {
        out.push('Z');
    } else {
        let sign = if offset < 0 { '-' } else { '+' };
        let m = offset.unsigned_abs() / 60;
        let _ = write!(out, "{sign}{:02}:{:02}", m / 60, m % 60);
    }
}

/// A JSON string as slog writes it: like `encoding/json` but without
/// escaping `<`, `>` and `&`.
fn json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{2028}' | '\u{2029}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// A float as `encoding/json` writes it: shortest form, exponent notation
/// below 1e-6 and from 1e21 on (`1e-7`, `1e+21`).
fn json_float(out: &mut String, f: f64) {
    let a = f.abs();
    if a != 0.0 && !(1e-6..1e21).contains(&a) {
        let s = format!("{f:e}");
        match s.split_once('e') {
            Some((m, e)) if !e.starts_with('-') => {
                let _ = write!(out, "{m}e+{e}");
            }
            _ => out.push_str(&s),
        }
    } else {
        let _ = write!(out, "{f}");
    }
}

/// `info!("plugin", "fmt", args)` or `info!(None, ...)`-style helpers.
#[macro_export]
macro_rules! info {
    (plugin = $p:expr, $($arg:tt)*) => { $crate::log::emit("INFO", Some($p), format_args!($($arg)*)) };
    ($($arg:tt)*) => { $crate::log::emit("INFO", None, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! warning {
    (plugin = $p:expr, $($arg:tt)*) => { $crate::log::emit("WARNING", Some($p), format_args!($($arg)*)) };
    ($($arg:tt)*) => { $crate::log::emit("WARNING", None, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! error {
    (plugin = $p:expr, $($arg:tt)*) => { $crate::log::emit("ERROR", Some($p), format_args!($($arg)*)) };
    ($($arg:tt)*) => { $crate::log::emit("ERROR", None, format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! debug {
    (plugin = $p:expr, $($arg:tt)*) => {
        if $crate::log::debug_enabled() { $crate::log::emit("DEBUG", Some($p), format_args!($($arg)*)) }
    };
    ($($arg:tt)*) => {
        if $crate::log::debug_enabled() { $crate::log::emit("DEBUG", None, format_args!($($arg)*)) }
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn at(secs: u64, nanos: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(secs, nanos)
    }

    /// The records Go's `slog.JSONHandler` writes for the same input
    /// (checked with go1.27: escapes, level names, float and null fields).
    #[test]
    fn records_match_slog() {
        // 2026-09-15T05:30:00.12Z, shown at +02:30
        let t = at(1_789_450_200, 120_000_000);
        assert_eq!(
            json_record(
                t,
                9000,
                "WARNING",
                "q \"v\"\nn\rl\t\\e <a>&b \x01 \x7f \u{2028} é",
                &[("plugin", Value::Str("p"))]
            ),
            "{\"time\":\"2026-09-15T08:00:00.12+02:30\",\"level\":\"WARN\",\"msg\":\"q \\\"v\\\"\\nn\\rl\\t\\\\e <a>&b \\u0001 \x7f \\u2028 é\",\"plugin\":\"p\"}\n"
        );
        assert_eq!(
            json_record(
                t,
                9000,
                "INFO",
                "m",
                &[
                    ("d", Value::Float(0.0000012)),
                    ("e", Value::Float(0.000123)),
                    ("s", Value::Float(1.2e-7)),
                    ("z", Value::Float(0.0)),
                    ("o", Value::Float(1.0)),
                    ("b", Value::Float(1e21)),
                    ("rcode", Value::Null),
                    ("t", Value::Bool(false)),
                    ("i", Value::Int(-3)),
                ]
            ),
            "{\"time\":\"2026-09-15T08:00:00.12+02:30\",\"level\":\"INFO\",\"msg\":\"m\",\"d\":0.0000012,\"e\":0.000123,\"s\":1.2e-7,\"z\":0,\"o\":1,\"b\":1e+21,\"rcode\":null,\"t\":false,\"i\":-3}\n"
        );
    }

    #[test]
    fn timestamps() {
        let ts = |t, off| {
            let mut s = String::new();
            rfc3339_nano(&mut s, t, off);
            s
        };
        assert_eq!(ts(at(1_767_323_045, 0), 0), "2026-01-02T03:04:05Z");
        assert_eq!(ts(at(1_767_323_045, 1), 0), "2026-01-02T03:04:05.000000001Z");
        // west of UTC, across midnight and a year boundary
        assert_eq!(
            ts(at(1_767_225_600, 500_000_000), -5 * 3600),
            "2025-12-31T19:00:00.5-05:00"
        );
        // leap day
        assert_eq!(ts(at(1_709_208_000, 0), 0), "2024-02-29T12:00:00Z");
        assert_eq!(ts(at(0, 0), 0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn levels_and_formats() {
        for (level, want) in [
            ("DEBUG", "DEBUG"),
            ("INFO", "INFO"),
            ("WARNING", "WARN"),
            ("ERROR", "ERROR"),
            ("FATAL", "FATAL"),
        ] {
            let r = json_record(at(0, 0), 0, level, "x", &[]);
            assert!(r.contains(&format!("\"level\":\"{want}\"")), "{r}");
        }
        assert_eq!(
            set_format("invalid").unwrap_err(),
            "unknown log format \"invalid\": expected text or json"
        );
        assert!(!is_json());
    }
}
