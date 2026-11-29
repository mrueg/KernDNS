//! The parts of Go's `time` package expr-lang's builtins expose: times
//! with a location, `Format`/`Parse` layouts, durations and their
//! `String`/`ParseDuration`, `LoadLocation` (from the system's zoneinfo,
//! like Go).

use std::fmt;

use jiff::Timestamp;
use jiff::tz::TimeZone;

/// A `*time.Location`.
#[derive(Debug, Clone)]
pub enum Loc {
    Utc,
    Local,
    Fixed { name: String, offset: i32 },
    Zone { name: String, tz: TimeZone },
}

impl PartialEq for Loc {
    fn eq(&self, other: &Loc) -> bool {
        match (self, other) {
            (Loc::Fixed { name: a, offset: x }, Loc::Fixed { name: b, offset: y }) => a == b && x == y,
            (Loc::Utc, Loc::Utc) | (Loc::Local, Loc::Local) => true,
            (Loc::Zone { name: a, .. }, Loc::Zone { name: b, .. }) => a == b,
            _ => false,
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Tests pin `time.Local`: its name and zone.
    pub static TEST_LOCAL: std::cell::RefCell<Option<(String, TimeZone)>> = const { std::cell::RefCell::new(None) };
}

/// `time.Local` the way Go's `initLocal` sets it up: named `Local` when
/// read from `/etc/localtime` (or a `TZ` path), named after `TZ` when that
/// is a zone, and a zone named `UTC` when `TZ` is empty or `UTC` or the
/// zone can't be loaded (CoreDNS's images have no `/etc/localtime`).
fn local_zone() -> (String, TimeZone) {
    #[cfg(test)]
    if let Some(z) = TEST_LOCAL.with(|t| t.borrow().clone()) {
        return z;
    }
    static LOCAL: std::sync::OnceLock<(String, TimeZone)> = std::sync::OnceLock::new();
    LOCAL
        .get_or_init(|| {
            let utc = ("UTC".to_string(), TimeZone::UTC);
            match std::env::var("TZ") {
                Err(_) => TimeZone::try_system().map_or(utc, |tz| ("Local".into(), tz)),
                Ok(tz) => {
                    let tz = tz.strip_prefix(':').unwrap_or(&tz).to_string();
                    if tz.is_empty() || tz == "UTC" {
                        utc
                    } else if tz.starts_with('/') {
                        TimeZone::try_system().map_or(utc, |z| ("Local".into(), z))
                    } else {
                        TimeZone::get(&tz).map_or(utc, |z| (tz, z))
                    }
                }
            }
        })
        .clone()
}

fn local_tz() -> TimeZone {
    local_zone().1
}

impl Loc {
    /// `Location.String()`.
    pub fn name(&self) -> String {
        match self {
            Loc::Utc => "UTC".into(),
            Loc::Local => local_zone().0,
            Loc::Fixed { name, .. } | Loc::Zone { name, .. } => name.clone(),
        }
    }

    /// The zone in effect at a Unix time: abbreviation, offset east of
    /// UTC in seconds, daylight saving.
    pub fn lookup(&self, secs: i64) -> (String, i32, bool) {
        match self {
            Loc::Utc => ("UTC".into(), 0, false),
            Loc::Fixed { name, offset } => (name.clone(), *offset, false),
            Loc::Local => lookup_tz(&local_tz(), secs),
            Loc::Zone { tz, .. } => lookup_tz(tz, secs),
        }
    }

    /// `time.LoadLocation`.
    pub fn load(name: &str) -> Result<Loc, String> {
        if name.is_empty() || name == "UTC" {
            return Ok(Loc::Utc);
        }
        if name == "Local" {
            return Ok(Loc::Local);
        }
        if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
            return Err("time: invalid location name".into());
        }
        match TimeZone::get(name) {
            Ok(tz) => Ok(Loc::Zone {
                name: name.to_string(),
                tz,
            }),
            Err(_) => Err(format!("unknown time zone {name}")),
        }
    }

    /// `lookupName`: the offset of the zone abbreviation `name` around
    /// Unix time `secs`, if the location uses it.
    fn lookup_name(&self, name: &str, secs: i64) -> Option<i32> {
        for delta in [0, -86400 * 182, 86400 * 182] {
            let (n, off, _) = self.lookup(secs + delta);
            if n == name {
                let (n2, off2, _) = self.lookup(secs - i64::from(off));
                return Some(if n2 == name { off2 } else { off });
            }
        }
        None
    }
}

fn lookup_tz(tz: &TimeZone, secs: i64) -> (String, i32, bool) {
    let ts = Timestamp::from_second(secs.clamp(Timestamp::MIN.as_second(), Timestamp::MAX.as_second()))
        .unwrap_or(Timestamp::UNIX_EPOCH);
    let info = tz.to_offset_info(ts);
    (
        info.abbreviation().to_string(),
        info.offset().seconds(),
        info.dst().is_dst(),
    )
}

/// A `time.Time` (without the monotonic clock reading).
#[derive(Debug, Clone, PartialEq)]
pub struct Time {
    /// Seconds since the Unix epoch.
    pub secs: i64,
    pub nsec: u32,
    pub loc: Loc,
}

const NANOS: i64 = 1_000_000_000;
/// Seconds from January 1, year 1 to the Unix epoch.
const UNIX_TO_INTERNAL: i64 = (1969 * 365 + 1969 / 4 - 1969 / 100 + 1969 / 400) * 86400;

/// Days since 1970-01-01 of a proleptic Gregorian date (`m` 1..=12).
pub fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// The date of a day number from [`days_from_civil`].
pub fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn is_leap(y: i64) -> bool {
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

fn days_in(m: i64, y: i64) -> i64 {
    match m {
        2 if is_leap(y) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// The civil fields of a time in its location.
struct Fields {
    name: String,
    offset: i32,
    year: i64,
    month: i64,
    day: i64,
    yday: i64,
    weekday: i64,
    hour: i64,
    min: i64,
    sec: i64,
}

impl Time {
    pub fn new(secs: i64, nsec: u32, loc: Loc) -> Time {
        Time { secs, nsec, loc }
    }

    fn fields(&self) -> Fields {
        let (name, offset, _) = self.loc.lookup(self.secs);
        let local = self.secs + i64::from(offset);
        let days = local.div_euclid(86400);
        let sod = local.rem_euclid(86400);
        let (year, month, day) = civil_from_days(days);
        Fields {
            name,
            offset,
            year,
            month,
            day,
            yday: days - days_from_civil(year, 1, 1) + 1,
            weekday: (days + 4).rem_euclid(7),
            hour: sod / 3600,
            min: sod % 3600 / 60,
            sec: sod % 60,
        }
    }

    /// `time.Date`, normalizing out-of-range fields like Go.
    #[allow(clippy::too_many_arguments)]
    pub fn date(year: i64, month: i64, day: i64, hour: i64, min: i64, sec: i64, nsec: i64, loc: Loc) -> Time {
        let mut m = month - 1;
        let year = year + m.div_euclid(12);
        m = m.rem_euclid(12);
        let sec = sec + nsec.div_euclid(NANOS);
        let nsec = nsec.rem_euclid(NANOS);
        let days = days_from_civil(year, m + 1, 1) + day - 1;
        let mut unix = days
            .wrapping_mul(86400)
            .wrapping_add(hour.wrapping_mul(3600))
            .wrapping_add(min.wrapping_mul(60))
            .wrapping_add(sec);
        let (_, off, _) = loc.lookup(unix);
        if off != 0 {
            let (_, off2, _) = loc.lookup(unix - i64::from(off));
            unix -= i64::from(off2);
        }
        Time::new(unix, nsec as u32, loc)
    }

    pub fn with_loc(&self, loc: Loc) -> Time {
        Time::new(self.secs, self.nsec, loc)
    }

    pub fn add(&self, d: i64) -> Time {
        let mut secs = self.secs.wrapping_add(d / NANOS);
        let mut nsec = i64::from(self.nsec) + d % NANOS;
        if nsec >= NANOS {
            secs = secs.wrapping_add(1);
            nsec -= NANOS;
        } else if nsec < 0 {
            secs = secs.wrapping_sub(1);
            nsec += NANOS;
        }
        Time::new(secs, nsec as u32, self.loc.clone())
    }

    /// `t.Sub(u)`, saturating like Go.
    pub fn sub(&self, u: &Time) -> i64 {
        let d = (i128::from(self.secs) - i128::from(u.secs)) * i128::from(NANOS) + i128::from(self.nsec)
            - i128::from(u.nsec);
        d.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
    }

    pub fn add_date(&self, years: i64, months: i64, days: i64) -> Time {
        let f = self.fields();
        Time::date(
            f.year + years,
            f.month + months,
            f.day + days,
            f.hour,
            f.min,
            f.sec,
            i64::from(self.nsec),
            self.loc.clone(),
        )
    }

    pub fn year(&self) -> i64 {
        self.fields().year
    }
    pub fn month(&self) -> i64 {
        self.fields().month
    }
    pub fn day(&self) -> i64 {
        self.fields().day
    }
    pub fn hour(&self) -> i64 {
        self.fields().hour
    }
    pub fn minute(&self) -> i64 {
        self.fields().min
    }
    pub fn second(&self) -> i64 {
        self.fields().sec
    }
    pub fn weekday(&self) -> i64 {
        self.fields().weekday
    }
    pub fn year_day(&self) -> i64 {
        self.fields().yday
    }

    /// The year of `ISOWeek` (its first result).
    pub fn iso_year(&self) -> i64 {
        let f = self.fields();
        // the Thursday of this week decides the year
        let days = (self.secs + i64::from(f.offset)).div_euclid(86400);
        let wd = (f.weekday + 6) % 7; // Monday = 0
        let thu = days - wd + 3;
        civil_from_days(thu).0
    }

    pub fn zone(&self) -> (String, i32) {
        let (n, o, _) = self.loc.lookup(self.secs);
        (n, o)
    }

    pub fn is_dst(&self) -> bool {
        self.loc.lookup(self.secs).2
    }

    pub fn is_zero(&self) -> bool {
        self.secs == -UNIX_TO_INTERNAL && self.nsec == 0
    }

    pub fn unix_nano(&self) -> i64 {
        self.secs.wrapping_mul(NANOS).wrapping_add(i64::from(self.nsec))
    }

    /// The remainder of the time since year 1 divided by `d` (`div`).
    fn rem(&self, d: i64) -> i64 {
        let total = (i128::from(self.secs) + i128::from(UNIX_TO_INTERNAL)) * i128::from(NANOS) + i128::from(self.nsec);
        total.rem_euclid(i128::from(d)) as i64
    }

    pub fn truncate(&self, d: i64) -> Time {
        if d <= 0 {
            return self.clone();
        }
        self.add(-self.rem(d))
    }

    pub fn round(&self, d: i64) -> Time {
        if d <= 0 {
            return self.clone();
        }
        let r = self.rem(d);
        if less_than_half(r, d) {
            self.add(-r)
        } else {
            self.add(d - r)
        }
    }

    /// `t.Format(layout)`.
    pub fn format(&self, layout: &str) -> String {
        if layout == RFC3339 || layout == RFC3339_NANO {
            return self.format_rfc3339(layout == RFC3339_NANO);
        }
        let f = self.fields();
        let mut b = String::new();
        let mut layout = layout;
        while !layout.is_empty() {
            let (prefix, std, suffix) = next_std_chunk(layout);
            b.push_str(prefix);
            if std == 0 {
                break;
            }
            layout = suffix;
            match std & STD_MASK {
                STD_YEAR => append_int(&mut b, f.year.abs() % 100, 2),
                STD_LONG_YEAR => append_int(&mut b, f.year, 4),
                STD_MONTH => b.push_str(&super::value::month_name(f.month)[..3]),
                STD_LONG_MONTH => b.push_str(&super::value::month_name(f.month)),
                STD_NUM_MONTH => append_int(&mut b, f.month, 0),
                STD_ZERO_MONTH => append_int(&mut b, f.month, 2),
                STD_WEEKDAY => b.push_str(&super::value::weekday_name(f.weekday)[..3]),
                STD_LONG_WEEKDAY => b.push_str(&super::value::weekday_name(f.weekday)),
                STD_DAY => append_int(&mut b, f.day, 0),
                STD_UNDER_DAY => {
                    if f.day < 10 {
                        b.push(' ');
                    }
                    append_int(&mut b, f.day, 0);
                }
                STD_ZERO_DAY => append_int(&mut b, f.day, 2),
                STD_UNDER_YEAR_DAY => {
                    if f.yday < 100 {
                        b.push(' ');
                        if f.yday < 10 {
                            b.push(' ');
                        }
                    }
                    append_int(&mut b, f.yday, 0);
                }
                STD_ZERO_YEAR_DAY => append_int(&mut b, f.yday, 3),
                STD_HOUR => append_int(&mut b, f.hour, 2),
                STD_HOUR12 | STD_ZERO_HOUR12 => {
                    let hr = if f.hour % 12 == 0 { 12 } else { f.hour % 12 };
                    append_int(&mut b, hr, if std & STD_MASK == STD_HOUR12 { 0 } else { 2 });
                }
                STD_MINUTE => append_int(&mut b, f.min, 0),
                STD_ZERO_MINUTE => append_int(&mut b, f.min, 2),
                STD_SECOND => append_int(&mut b, f.sec, 0),
                STD_ZERO_SECOND => append_int(&mut b, f.sec, 2),
                STD_PM => b.push_str(if f.hour >= 12 { "PM" } else { "AM" }),
                STD_LOWER_PM => b.push_str(if f.hour >= 12 { "pm" } else { "am" }),
                s @ STD_ISO8601_TZ..=STD_NUM_COLON_SECONDS_TZ => {
                    let iso = s <= STD_ISO8601_COLON_SECONDS_TZ;
                    if f.offset == 0 && iso {
                        b.push('Z');
                        continue;
                    }
                    let mut zone = f.offset / 60;
                    let mut absoffset = f.offset;
                    if zone < 0 {
                        b.push('-');
                        zone = -zone;
                        absoffset = -absoffset;
                    } else {
                        b.push('+');
                    }
                    append_int(&mut b, i64::from(zone / 60), 2);
                    let colon = matches!(
                        s,
                        STD_ISO8601_COLON_TZ
                            | STD_NUM_COLON_TZ
                            | STD_ISO8601_COLON_SECONDS_TZ
                            | STD_NUM_COLON_SECONDS_TZ
                    );
                    if colon {
                        b.push(':');
                    }
                    if s != STD_NUM_SHORT_TZ && s != STD_ISO8601_SHORT_TZ {
                        append_int(&mut b, i64::from(zone % 60), 2);
                    }
                    if matches!(
                        s,
                        STD_ISO8601_SECONDS_TZ
                            | STD_NUM_SECONDS_TZ
                            | STD_NUM_COLON_SECONDS_TZ
                            | STD_ISO8601_COLON_SECONDS_TZ
                    ) {
                        if matches!(s, STD_NUM_COLON_SECONDS_TZ | STD_ISO8601_COLON_SECONDS_TZ) {
                            b.push(':');
                        }
                        append_int(&mut b, i64::from(absoffset % 60), 2);
                    }
                }
                STD_TZ => {
                    if !f.name.is_empty() {
                        b.push_str(&f.name);
                        continue;
                    }
                    let mut zone = f.offset / 60;
                    if zone < 0 {
                        b.push('-');
                        zone = -zone;
                    } else {
                        b.push('+');
                    }
                    append_int(&mut b, i64::from(zone / 60), 2);
                    append_int(&mut b, i64::from(zone % 60), 2);
                }
                STD_FRAC_SECOND0 | STD_FRAC_SECOND9 => append_nano(&mut b, self.nsec, std),
                _ => {}
            }
        }
        b
    }

    fn format_rfc3339(&self, nanos: bool) -> String {
        let f = self.fields();
        let mut b = String::new();
        append_int(&mut b, f.year, 4);
        b.push('-');
        append_int(&mut b, f.month, 2);
        b.push('-');
        append_int(&mut b, f.day, 2);
        b.push('T');
        append_int(&mut b, f.hour, 2);
        b.push(':');
        append_int(&mut b, f.min, 2);
        b.push(':');
        append_int(&mut b, f.sec, 2);
        if nanos {
            append_nano(&mut b, self.nsec, std_frac_second(STD_FRAC_SECOND9, 9, '.'));
        }
        if f.offset == 0 {
            b.push('Z');
            return b;
        }
        let mut zone = f.offset / 60;
        if zone < 0 {
            b.push('-');
            zone = -zone;
        } else {
            b.push('+');
        }
        append_int(&mut b, i64::from(zone / 60), 2);
        b.push(':');
        append_int(&mut b, i64::from(zone % 60), 2);
        b
    }
}

impl fmt::Display for Time {
    /// `Time.String()` (Go also appends the monotonic clock reading of
    /// `now()`, which KernDNS doesn't keep).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format("2006-01-02 15:04:05.999999999 -0700 MST"))
    }
}

fn less_than_half(x: i64, y: i64) -> bool {
    (x as u64).wrapping_add(x as u64) < y as u64
}

pub const RFC3339: &str = "2006-01-02T15:04:05Z07:00";
pub const RFC3339_NANO: &str = "2006-01-02T15:04:05.999999999Z07:00";

const STD_NEED_DATE: u32 = 1 << 8;
const STD_NEED_YDAY: u32 = 1 << 9;
const STD_NEED_CLOCK: u32 = 1 << 10;
const STD_ARG_SHIFT: u32 = 16;
const STD_SEPARATOR_SHIFT: u32 = 28;
const STD_MASK: u32 = (1 << STD_ARG_SHIFT) - 1;

const STD_LONG_MONTH: u32 = 1 + STD_NEED_DATE;
const STD_MONTH: u32 = 2 + STD_NEED_DATE;
const STD_NUM_MONTH: u32 = 3 + STD_NEED_DATE;
const STD_ZERO_MONTH: u32 = 4 + STD_NEED_DATE;
const STD_LONG_WEEKDAY: u32 = 5 + STD_NEED_DATE;
const STD_WEEKDAY: u32 = 6 + STD_NEED_DATE;
const STD_DAY: u32 = 7 + STD_NEED_DATE;
const STD_UNDER_DAY: u32 = 8 + STD_NEED_DATE;
const STD_ZERO_DAY: u32 = 9 + STD_NEED_DATE;
const STD_UNDER_YEAR_DAY: u32 = 10 + STD_NEED_YDAY;
const STD_ZERO_YEAR_DAY: u32 = 11 + STD_NEED_YDAY;
const STD_HOUR: u32 = 12 + STD_NEED_CLOCK;
const STD_HOUR12: u32 = 13 + STD_NEED_CLOCK;
const STD_ZERO_HOUR12: u32 = 14 + STD_NEED_CLOCK;
const STD_MINUTE: u32 = 15 + STD_NEED_CLOCK;
const STD_ZERO_MINUTE: u32 = 16 + STD_NEED_CLOCK;
const STD_SECOND: u32 = 17 + STD_NEED_CLOCK;
const STD_ZERO_SECOND: u32 = 18 + STD_NEED_CLOCK;
const STD_LONG_YEAR: u32 = 19 + STD_NEED_DATE;
const STD_YEAR: u32 = 20 + STD_NEED_DATE;
const STD_PM: u32 = 21 + STD_NEED_CLOCK;
const STD_LOWER_PM: u32 = 22 + STD_NEED_CLOCK;
const STD_TZ: u32 = 23;
const STD_ISO8601_TZ: u32 = 24;
const STD_ISO8601_SECONDS_TZ: u32 = 25;
const STD_ISO8601_SHORT_TZ: u32 = 26;
const STD_ISO8601_COLON_TZ: u32 = 27;
const STD_ISO8601_COLON_SECONDS_TZ: u32 = 28;
const STD_NUM_TZ: u32 = 29;
const STD_NUM_SECONDS_TZ: u32 = 30;
const STD_NUM_SHORT_TZ: u32 = 31;
const STD_NUM_COLON_TZ: u32 = 32;
const STD_NUM_COLON_SECONDS_TZ: u32 = 33;
const STD_FRAC_SECOND0: u32 = 34;
const STD_FRAC_SECOND9: u32 = 35;

const STD0X: [u32; 6] = [
    STD_ZERO_MONTH,
    STD_ZERO_DAY,
    STD_ZERO_HOUR12,
    STD_ZERO_MINUTE,
    STD_ZERO_SECOND,
    STD_YEAR,
];

fn starts_with_lower(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
}

fn std_frac_second(code: u32, n: usize, c: char) -> u32 {
    let v = code | (((n as u32) & 0xfff) << STD_ARG_SHIFT);
    if c == '.' { v } else { v | 1 << STD_SEPARATOR_SHIFT }
}

fn digits_len(std: u32) -> usize {
    ((std >> STD_ARG_SHIFT) & 0xfff) as usize
}

fn separator(std: u32) -> char {
    if std >> STD_SEPARATOR_SHIFT == 0 { '.' } else { ',' }
}

fn is_digit(s: &[u8], i: usize) -> bool {
    s.get(i).is_some_and(u8::is_ascii_digit)
}

/// `nextStdChunk`: the text before the first layout element, the
/// element, and the rest.
fn next_std_chunk(layout: &str) -> (&str, u32, &str) {
    let l = layout.as_bytes();
    let has = |i: usize, s: &str| layout.get(i..i + s.len()) == Some(s);
    for i in 0..l.len() {
        match l[i] {
            b'J' if has(i, "Jan") => {
                if has(i, "January") {
                    return (&layout[..i], STD_LONG_MONTH, &layout[i + 7..]);
                }
                if !starts_with_lower(&layout[i + 3..]) {
                    return (&layout[..i], STD_MONTH, &layout[i + 3..]);
                }
            }
            b'M' => {
                if has(i, "Mon") {
                    if has(i, "Monday") {
                        return (&layout[..i], STD_LONG_WEEKDAY, &layout[i + 6..]);
                    }
                    if !starts_with_lower(&layout[i + 3..]) {
                        return (&layout[..i], STD_WEEKDAY, &layout[i + 3..]);
                    }
                }
                if has(i, "MST") {
                    return (&layout[..i], STD_TZ, &layout[i + 3..]);
                }
            }
            b'0' => {
                if l.len() >= i + 2 && (b'1'..=b'6').contains(&l[i + 1]) {
                    return (&layout[..i], STD0X[usize::from(l[i + 1] - b'1')], &layout[i + 2..]);
                }
                if has(i, "002") {
                    return (&layout[..i], STD_ZERO_YEAR_DAY, &layout[i + 3..]);
                }
            }
            b'1' => {
                if l.get(i + 1) == Some(&b'5') {
                    return (&layout[..i], STD_HOUR, &layout[i + 2..]);
                }
                return (&layout[..i], STD_NUM_MONTH, &layout[i + 1..]);
            }
            b'2' => {
                if has(i, "2006") {
                    return (&layout[..i], STD_LONG_YEAR, &layout[i + 4..]);
                }
                return (&layout[..i], STD_DAY, &layout[i + 1..]);
            }
            b'_' => {
                if l.get(i + 1) == Some(&b'2') {
                    if has(i + 1, "2006") {
                        return (&layout[..i + 1], STD_LONG_YEAR, &layout[i + 5..]);
                    }
                    return (&layout[..i], STD_UNDER_DAY, &layout[i + 2..]);
                }
                if has(i, "__2") {
                    return (&layout[..i], STD_UNDER_YEAR_DAY, &layout[i + 3..]);
                }
            }
            b'3' => return (&layout[..i], STD_HOUR12, &layout[i + 1..]),
            b'4' => return (&layout[..i], STD_MINUTE, &layout[i + 1..]),
            b'5' => return (&layout[..i], STD_SECOND, &layout[i + 1..]),
            b'P' if l.get(i + 1) == Some(&b'M') => return (&layout[..i], STD_PM, &layout[i + 2..]),
            b'p' if l.get(i + 1) == Some(&b'm') => return (&layout[..i], STD_LOWER_PM, &layout[i + 2..]),
            b'-' => {
                for (s, std) in [
                    ("-070000", STD_NUM_SECONDS_TZ),
                    ("-07:00:00", STD_NUM_COLON_SECONDS_TZ),
                    ("-0700", STD_NUM_TZ),
                    ("-07:00", STD_NUM_COLON_TZ),
                    ("-07", STD_NUM_SHORT_TZ),
                ] {
                    if has(i, s) {
                        return (&layout[..i], std, &layout[i + s.len()..]);
                    }
                }
            }
            b'Z' => {
                for (s, std) in [
                    ("Z070000", STD_ISO8601_SECONDS_TZ),
                    ("Z07:00:00", STD_ISO8601_COLON_SECONDS_TZ),
                    ("Z0700", STD_ISO8601_TZ),
                    ("Z07:00", STD_ISO8601_COLON_TZ),
                    ("Z07", STD_ISO8601_SHORT_TZ),
                ] {
                    if has(i, s) {
                        return (&layout[..i], std, &layout[i + s.len()..]);
                    }
                }
            }
            c @ (b'.' | b',') => {
                if let Some(&ch @ (b'0' | b'9')) = l.get(i + 1) {
                    let mut j = i + 1;
                    while j < l.len() && l[j] == ch {
                        j += 1;
                    }
                    if !is_digit(l, j) {
                        let code = if ch == b'9' { STD_FRAC_SECOND9 } else { STD_FRAC_SECOND0 };
                        return (
                            &layout[..i],
                            std_frac_second(code, j - (i + 1), c as char),
                            &layout[j..],
                        );
                    }
                }
            }
            _ => {}
        }
    }
    (layout, 0, "")
}

/// `appendInt`: `x` zero-padded to `width` digits.
fn append_int(b: &mut String, x: i64, width: usize) {
    if x < 0 {
        b.push('-');
    }
    let s = x.unsigned_abs().to_string();
    for _ in s.len()..width {
        b.push('0');
    }
    b.push_str(&s);
}

fn append_nano(b: &mut String, nsec: u32, std: u32) {
    let trim = std & STD_MASK == STD_FRAC_SECOND9;
    let n = digits_len(std);
    if trim && (n == 0 || nsec == 0) {
        return;
    }
    let dot = separator(std);
    let mut s = format!("{dot}{nsec:09}");
    if n < 9 {
        s.truncate(1 + n);
    }
    if trim {
        while s.ends_with('0') {
            s.pop();
        }
        if s.len() == 1 {
            s.clear();
        }
    }
    b.push_str(&s);
}

const SHORT_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const LONG_MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const SHORT_DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const LONG_DAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

/// `lookup`: a case-insensitive prefix match against a name table.
fn lookup<'a>(tab: &[&str], val: &'a str) -> Option<(i64, &'a str)> {
    for (i, v) in tab.iter().enumerate() {
        if val.len() >= v.len() && val.as_bytes()[..v.len()].eq_ignore_ascii_case(v.as_bytes()) {
            return Some((i as i64, &val[v.len()..]));
        }
    }
    None
}

fn getnum(s: &str, fixed: bool) -> Option<(i64, &str)> {
    let b = s.as_bytes();
    if !is_digit(b, 0) {
        return None;
    }
    if !is_digit(b, 1) {
        if fixed {
            return None;
        }
        return Some((i64::from(b[0] - b'0'), &s[1..]));
    }
    Some((i64::from(b[0] - b'0') * 10 + i64::from(b[1] - b'0'), &s[2..]))
}

fn getnum3(s: &str, fixed: bool) -> Option<(i64, &str)> {
    let b = s.as_bytes();
    let mut n = 0;
    let mut i = 0;
    while i < 3 && is_digit(b, i) {
        n = n * 10 + i64::from(b[i] - b'0');
        i += 1;
    }
    if i == 0 || (fixed && i != 3) {
        return None;
    }
    Some((n, &s[i..]))
}

fn cutspace(s: &str) -> &str {
    s.trim_start_matches(' ')
}

fn skip<'a>(mut value: &'a str, mut prefix: &str) -> Option<&'a str> {
    while let Some(p) = prefix.chars().next() {
        if p == ' ' {
            if !value.is_empty() && !value.starts_with(' ') {
                return None;
            }
            prefix = cutspace(prefix);
            value = cutspace(value);
            continue;
        }
        if !value.starts_with(p) {
            return None;
        }
        prefix = &prefix[p.len_utf8()..];
        value = &value[p.len_utf8()..];
    }
    Some(value)
}

/// `leadingInt`.
fn leading_int(s: &str) -> Option<(u64, &str)> {
    let b = s.as_bytes();
    let mut x: u64 = 0;
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        if x > (1 << 63) / 10 {
            return None;
        }
        x = x * 10 + u64::from(b[i] - b'0');
        if x > 1 << 63 {
            return None;
        }
        i += 1;
    }
    Some((x, &s[i..]))
}

fn atoi(s: &str) -> Option<i64> {
    let (neg, s) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let (q, rem) = leading_int(s)?;
    if !rem.is_empty() {
        return None;
    }
    let x = q as i64;
    Some(if neg { x.wrapping_neg() } else { x })
}

fn parse_nanoseconds(value: &str, nbytes: usize) -> Result<i64, Option<&'static str>> {
    if !matches!(value.as_bytes()[0], b'.' | b',') {
        return Err(None);
    }
    let nbytes = nbytes.min(10);
    let ns = atoi(&value[1..nbytes]).ok_or(None)?;
    if ns < 0 {
        return Err(Some("fractional second"));
    }
    let mut ns = ns;
    for _ in 0..10 - nbytes {
        ns *= 10;
    }
    Ok(ns)
}

fn parse_signed_offset(value: &str) -> usize {
    let b = value.as_bytes();
    if !matches!(b.first(), Some(b'-' | b'+')) {
        return 0;
    }
    match leading_int(&value[1..]) {
        Some((x, rem)) if rem.len() != value.len() - 1 && x <= 23 => value.len() - rem.len(),
        _ => 0,
    }
}

fn parse_time_zone(value: &str) -> Option<usize> {
    let b = value.as_bytes();
    if b.len() < 3 {
        return None;
    }
    if b.len() >= 4 && (&b[..4] == b"ChST" || &b[..4] == b"MeST") {
        return Some(4);
    }
    if &b[..3] == b"GMT" {
        let rest = &value[3..];
        return Some(if rest.is_empty() {
            3
        } else {
            3 + parse_signed_offset(rest)
        });
    }
    if b[0] == b'+' || b[0] == b'-' {
        let n = parse_signed_offset(value);
        return (n > 0).then_some(n);
    }
    let n_upper = b.iter().take(6).take_while(|c| c.is_ascii_uppercase()).count();
    match n_upper {
        5 if b[4] == b'T' => Some(5),
        4 if b[3] == b'T' || &b[..4] == b"WITA" => Some(4),
        3 => Some(3),
        _ => None,
    }
}

/// Go's `quote` for parse errors.
fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        if (c as u32) >= 0x80 || c < ' ' {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("\\x{b:02x}"));
            }
        } else {
            if c == '"' || c == '\\' {
                out.push('\\');
            }
            out.push(c);
        }
    }
    out.push('"');
    out
}

fn parse_error(layout: &str, value: &str, layout_elem: &str, value_elem: &str, message: &str) -> String {
    if message.is_empty() {
        format!(
            "parsing time {} as {}: cannot parse {} as {}",
            quote(value),
            quote(layout),
            quote(value_elem),
            quote(layout_elem)
        )
    } else {
        format!("parsing time {}{message}", quote(value))
    }
}

/// `time.Parse` (`default` UTC, `local` Local) and `time.ParseInLocation`
/// (both the location).
pub fn parse(layout: &str, value: &str, default: &Loc, local: &Loc) -> Result<Time, String> {
    if (layout == RFC3339 || layout == RFC3339_NANO)
        && let Some(t) = parse_rfc3339(value, local)
    {
        return Ok(t);
    }
    let (alayout, avalue) = (layout, value);
    let mut layout = layout;
    let mut value = value;
    let mut range_err: Option<&str> = None;
    let (mut am_set, mut pm_set) = (false, false);
    let mut year = 0i64;
    let mut month = -1i64;
    let mut day = -1i64;
    let mut yday = -1i64;
    let (mut hour, mut min, mut sec, mut nsec) = (0i64, 0i64, 0i64, 0i64);
    let mut z: Option<Loc> = None;
    let mut zone_offset = -1i64;
    let mut zone_name = String::new();
    loop {
        let (prefix, std, suffix) = next_std_chunk(layout);
        let stdstr = &layout[prefix.len()..layout.len() - suffix.len()];
        value = match skip(value, prefix) {
            Some(v) => v,
            None => return Err(parse_error(alayout, avalue, prefix, value, "")),
        };
        if std == 0 {
            if !value.is_empty() {
                return Err(parse_error(
                    alayout,
                    avalue,
                    "",
                    value,
                    &format!(": extra text: {}", quote(value)),
                ));
            }
            break;
        }
        layout = suffix;
        let hold = value;
        let mut ok = true;
        match std & STD_MASK {
            STD_YEAR => {
                if value.len() < 2 || !value.is_char_boundary(2) {
                    ok = false;
                } else {
                    let (p, rest) = value.split_at(2);
                    value = rest;
                    match atoi(p) {
                        Some(y) => year = if y >= 69 { y + 1900 } else { y + 2000 },
                        None => ok = false,
                    }
                }
            }
            STD_LONG_YEAR => {
                if value.len() < 4 || !is_digit(value.as_bytes(), 0) || !value.is_char_boundary(4) {
                    ok = false;
                } else {
                    let (p, rest) = value.split_at(4);
                    value = rest;
                    match atoi(p) {
                        Some(y) => year = y,
                        None => ok = false,
                    }
                }
            }
            STD_MONTH | STD_LONG_MONTH => {
                let tab: &[&str] = if std & STD_MASK == STD_MONTH {
                    &SHORT_MONTHS
                } else {
                    &LONG_MONTHS
                };
                match lookup(tab, value) {
                    Some((m, rest)) => {
                        month = m + 1;
                        value = rest;
                    }
                    None => ok = false,
                }
            }
            STD_NUM_MONTH | STD_ZERO_MONTH => match getnum(value, std & STD_MASK == STD_ZERO_MONTH) {
                Some((m, rest)) => {
                    month = m;
                    value = rest;
                    if !(1..=12).contains(&m) {
                        range_err = Some("month");
                    }
                }
                None => ok = false,
            },
            STD_WEEKDAY | STD_LONG_WEEKDAY => {
                let tab: &[&str] = if std & STD_MASK == STD_WEEKDAY {
                    &SHORT_DAYS
                } else {
                    &LONG_DAYS
                };
                match lookup(tab, value) {
                    Some((_, rest)) => value = rest,
                    None => ok = false,
                }
            }
            STD_DAY | STD_UNDER_DAY | STD_ZERO_DAY => {
                if std & STD_MASK == STD_UNDER_DAY && value.starts_with(' ') {
                    value = &value[1..];
                }
                match getnum(value, std & STD_MASK == STD_ZERO_DAY) {
                    Some((d, rest)) => {
                        day = d;
                        value = rest;
                    }
                    None => ok = false,
                }
            }
            STD_UNDER_YEAR_DAY | STD_ZERO_YEAR_DAY => {
                for _ in 0..2 {
                    if std & STD_MASK == STD_UNDER_YEAR_DAY && value.starts_with(' ') {
                        value = &value[1..];
                    }
                }
                match getnum3(value, std & STD_MASK == STD_ZERO_YEAR_DAY) {
                    Some((d, rest)) => {
                        yday = d;
                        value = rest;
                    }
                    None => ok = false,
                }
            }
            STD_HOUR => match getnum(value, false) {
                Some((h, rest)) => {
                    hour = h;
                    value = rest;
                    if !(0..24).contains(&h) {
                        range_err = Some("hour");
                    }
                }
                None => ok = false,
            },
            STD_HOUR12 | STD_ZERO_HOUR12 => match getnum(value, std & STD_MASK == STD_ZERO_HOUR12) {
                Some((h, rest)) => {
                    hour = h;
                    value = rest;
                    if !(0..=12).contains(&h) {
                        range_err = Some("hour");
                    }
                }
                None => ok = false,
            },
            STD_MINUTE | STD_ZERO_MINUTE => match getnum(value, std & STD_MASK == STD_ZERO_MINUTE) {
                Some((m, rest)) => {
                    min = m;
                    value = rest;
                    if !(0..60).contains(&m) {
                        range_err = Some("minute");
                    }
                }
                None => ok = false,
            },
            STD_SECOND | STD_ZERO_SECOND => match getnum(value, std & STD_MASK == STD_ZERO_SECOND) {
                Some((s, rest)) => {
                    sec = s;
                    value = rest;
                    if !(0..60).contains(&s) {
                        range_err = Some("second");
                    } else if value.len() >= 2
                        && matches!(value.as_bytes()[0], b'.' | b',')
                        && is_digit(value.as_bytes(), 1)
                    {
                        let (_, next, _) = next_std_chunk(layout);
                        let next = next & STD_MASK;
                        if next != STD_FRAC_SECOND0 && next != STD_FRAC_SECOND9 {
                            let mut n = 2;
                            while n < value.len() && is_digit(value.as_bytes(), n) {
                                n += 1;
                            }
                            match parse_nanoseconds(value, n) {
                                Ok(ns) => nsec = ns,
                                Err(Some(r)) => range_err = Some(r),
                                Err(None) => ok = false,
                            }
                            value = &value[n..];
                        }
                    }
                }
                None => ok = false,
            },
            STD_PM | STD_LOWER_PM => {
                if value.len() < 2 || !value.is_char_boundary(2) {
                    ok = false;
                } else {
                    let (p, rest) = value.split_at(2);
                    value = rest;
                    let (pm, am) = if std & STD_MASK == STD_PM {
                        ("PM", "AM")
                    } else {
                        ("pm", "am")
                    };
                    if p == pm {
                        pm_set = true;
                    } else if p == am {
                        am_set = true;
                    } else {
                        ok = false;
                    }
                }
            }
            s @ STD_ISO8601_TZ..=STD_NUM_COLON_SECONDS_TZ => {
                if s <= STD_ISO8601_COLON_SECONDS_TZ && value.starts_with('Z') {
                    value = &value[1..];
                    z = Some(Loc::Utc);
                } else {
                    let b = value.as_bytes();
                    let parts = if s == STD_ISO8601_COLON_TZ || s == STD_NUM_COLON_TZ {
                        (b.len() >= 6 && b[3] == b':').then_some((1..3, 4..6, None, 6))
                    } else if s == STD_NUM_SHORT_TZ || s == STD_ISO8601_SHORT_TZ {
                        (b.len() >= 3).then_some((1..3, 0..0, None, 3))
                    } else if s == STD_ISO8601_COLON_SECONDS_TZ || s == STD_NUM_COLON_SECONDS_TZ {
                        (b.len() >= 9 && b[3] == b':' && b[6] == b':').then_some((1..3, 4..6, Some(7..9), 9))
                    } else if s == STD_ISO8601_SECONDS_TZ || s == STD_NUM_SECONDS_TZ {
                        (b.len() >= 7).then_some((1..3, 3..5, Some(5..7), 7))
                    } else {
                        (b.len() >= 5).then_some((1..3, 3..5, None, 5))
                    };
                    match parts {
                        Some((h, m, sx, len)) if value.is_char_boundary(len) => {
                            let field = |r: std::ops::Range<usize>| -> Option<i64> {
                                if r.is_empty() {
                                    return Some(0);
                                }
                                getnum(value.get(r)?, true).map(|(n, _)| n)
                            };
                            let parsed = (|| Some((field(h)?, field(m)?, sx.map_or(Some(0), field)?)))();
                            let sign = b[0];
                            value = &value[len..];
                            match parsed {
                                Some((hr, mm, ss)) => {
                                    if hr > 24 {
                                        range_err = Some("time zone offset hour");
                                    }
                                    if mm > 60 {
                                        range_err = Some("time zone offset minute");
                                    }
                                    if ss > 60 {
                                        range_err = Some("time zone offset second");
                                    }
                                    zone_offset = (hr * 60 + mm) * 60 + ss;
                                    match sign {
                                        b'+' => {}
                                        b'-' => zone_offset = -zone_offset,
                                        _ => ok = false,
                                    }
                                }
                                None => ok = false,
                            }
                        }
                        _ => ok = false,
                    }
                }
            }
            STD_TZ => {
                if value.starts_with("UTC") {
                    z = Some(Loc::Utc);
                    value = &value[3..];
                } else {
                    match parse_time_zone(value) {
                        Some(n) if value.is_char_boundary(n) => {
                            zone_name = value[..n].to_string();
                            value = &value[n..];
                        }
                        _ => ok = false,
                    }
                }
            }
            STD_FRAC_SECOND0 => {
                let ndigit = 1 + digits_len(std);
                if value.len() < ndigit || !value.is_char_boundary(ndigit) {
                    ok = false;
                } else {
                    match parse_nanoseconds(value, ndigit) {
                        Ok(ns) => nsec = ns,
                        Err(Some(r)) => range_err = Some(r),
                        Err(None) => ok = false,
                    }
                    value = &value[ndigit..];
                }
            }
            STD_FRAC_SECOND9 => {
                let b = value.as_bytes();
                if b.len() >= 2 && matches!(b[0], b'.' | b',') && b[1].is_ascii_digit() {
                    let mut i = 0;
                    while i + 1 < b.len() && b[i + 1].is_ascii_digit() {
                        i += 1;
                    }
                    match parse_nanoseconds(value, 1 + i) {
                        Ok(ns) => nsec = ns,
                        Err(Some(r)) => range_err = Some(r),
                        Err(None) => ok = false,
                    }
                    value = &value[1 + i..];
                }
            }
            _ => {}
        }
        if let Some(r) = range_err {
            return Err(parse_error(
                alayout,
                avalue,
                stdstr,
                value,
                &format!(": {r} out of range"),
            ));
        }
        if !ok {
            return Err(parse_error(alayout, avalue, stdstr, hold, ""));
        }
    }
    if pm_set && hour < 12 {
        hour += 12;
    } else if am_set && hour == 12 {
        hour = 0;
    }
    if yday >= 0 {
        let mut d = 0;
        let mut m = 0;
        if is_leap(year) {
            if yday == 31 + 29 {
                m = 2;
                d = 29;
            } else if yday > 31 + 29 {
                yday -= 1;
            }
        }
        if !(1..=365).contains(&yday) {
            return Err(parse_error(alayout, avalue, "", value, ": day-of-year out of range"));
        }
        if m == 0 {
            m = (yday - 1) / 31 + 1;
            if days_before(m + 1) < yday {
                m += 1;
            }
            d = yday - days_before(m);
        }
        if month >= 0 && month != m {
            return Err(parse_error(
                alayout,
                avalue,
                "",
                value,
                ": day-of-year does not match month",
            ));
        }
        month = m;
        if day >= 0 && day != d {
            return Err(parse_error(
                alayout,
                avalue,
                "",
                value,
                ": day-of-year does not match day",
            ));
        }
        day = d;
    } else {
        if month < 0 {
            month = 1;
        }
        if day < 0 {
            day = 1;
        }
    }
    if day < 1 || day > days_in(month, year) {
        return Err(parse_error(alayout, avalue, "", value, ": day out of range"));
    }
    if let Some(z) = z {
        return Ok(Time::date(year, month, day, hour, min, sec, nsec, z));
    }
    if zone_offset != -1 {
        let mut t = Time::date(year, month, day, hour, min, sec, nsec, Loc::Utc);
        t.secs -= zone_offset;
        let (name, offset, _) = local.lookup(t.secs);
        if i64::from(offset) == zone_offset && (zone_name.is_empty() || name == zone_name) {
            return Ok(t.with_loc(local.clone()));
        }
        return Ok(t.with_loc(Loc::Fixed {
            name: zone_name,
            offset: zone_offset as i32,
        }));
    }
    if !zone_name.is_empty() {
        let mut t = Time::date(year, month, day, hour, min, sec, nsec, Loc::Utc);
        if let Some(offset) = local.lookup_name(&zone_name, t.secs) {
            t.secs -= i64::from(offset);
            return Ok(t.with_loc(local.clone()));
        }
        let mut offset = 0;
        if zone_name.len() > 3 && zone_name.starts_with("GMT") {
            offset = atoi(&zone_name[3..]).unwrap_or(0) * 3600;
        }
        return Ok(t.with_loc(Loc::Fixed {
            name: zone_name,
            offset: offset as i32,
        }));
    }
    Ok(Time::date(year, month, day, hour, min, sec, nsec, default.clone()))
}

fn days_before(m: i64) -> i64 {
    const DB: [i64; 13] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 365];
    DB[(m - 1).clamp(0, 12) as usize]
}

fn parse_rfc3339(s: &str, local: &Loc) -> Option<Time> {
    let b = s.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let mut ok = true;
    let mut parse_uint = |s: &[u8], min: i64, max: i64| -> i64 {
        let mut x = 0i64;
        for &c in s {
            if !c.is_ascii_digit() {
                ok = false;
                return min;
            }
            x = x * 10 + i64::from(c - b'0');
        }
        if x < min || max < x {
            ok = false;
            return min;
        }
        x
    };
    let year = parse_uint(&b[0..4], 0, 9999);
    let month = parse_uint(&b[5..7], 1, 12);
    let day = parse_uint(&b[8..10], 1, days_in(month, year));
    let hour = parse_uint(&b[11..13], 0, 23);
    let min = parse_uint(&b[14..16], 0, 59);
    let sec = parse_uint(&b[17..19], 0, 59);
    if !ok || !(b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' && b[16] == b':') {
        return None;
    }
    let mut rest = &s[19..];
    let mut nsec = 0;
    let rb = rest.as_bytes();
    if rb.len() >= 2 && rb[0] == b'.' && rb[1].is_ascii_digit() {
        let mut n = 2;
        while n < rb.len() && rb[n].is_ascii_digit() {
            n += 1;
        }
        nsec = parse_nanoseconds(rest, n).unwrap_or(0);
        rest = &rest[n..];
    }
    let mut t = Time::date(year, month, day, hour, min, sec, nsec, Loc::Utc);
    if rest != "Z" {
        let rb = rest.as_bytes();
        if rb.len() != 6 {
            return None;
        }
        let mut ok = true;
        let mut parse_uint = |s: &[u8], min: i64, max: i64| -> i64 {
            let mut x = 0i64;
            for &c in s {
                if !c.is_ascii_digit() {
                    ok = false;
                    return min;
                }
                x = x * 10 + i64::from(c - b'0');
            }
            if x < min || max < x {
                ok = false;
                return min;
            }
            x
        };
        let hr = parse_uint(&rb[1..3], 0, 23);
        let mm = parse_uint(&rb[4..6], 0, 59);
        if !ok || !((rb[0] == b'-' || rb[0] == b'+') && rb[3] == b':') {
            return None;
        }
        let mut zone_offset = (hr * 60 + mm) * 60;
        if rb[0] == b'-' {
            zone_offset = -zone_offset;
        }
        t.secs -= zone_offset;
        let (_, offset, _) = local.lookup(t.secs);
        t = if i64::from(offset) == zone_offset {
            t.with_loc(local.clone())
        } else {
            t.with_loc(Loc::Fixed {
                name: String::new(),
                offset: zone_offset as i32,
            })
        };
    }
    Some(t)
}

/// `Duration.String()`.
pub fn format_duration(d: i64) -> String {
    let neg = d < 0;
    let mut u = d.unsigned_abs();
    let mut buf = [0u8; 32];
    let mut w = buf.len();
    let frac = |buf: &mut [u8], w: &mut usize, mut v: u64, prec: usize| -> u64 {
        let mut print = false;
        for _ in 0..prec {
            let digit = v % 10;
            print = print || digit != 0;
            if print {
                *w -= 1;
                buf[*w] = digit as u8 + b'0';
            }
            v /= 10;
        }
        if print {
            *w -= 1;
            buf[*w] = b'.';
        }
        v
    };
    let int = |buf: &mut [u8], w: &mut usize, mut v: u64| {
        if v == 0 {
            *w -= 1;
            buf[*w] = b'0';
        } else {
            while v > 0 {
                *w -= 1;
                buf[*w] = (v % 10) as u8 + b'0';
                v /= 10;
            }
        }
    };
    if u < NANOS as u64 {
        w -= 1;
        buf[w] = b's';
        w -= 1;
        let prec = if u == 0 {
            return "0s".into();
        } else if u < 1_000 {
            buf[w] = b'n';
            0
        } else if u < 1_000_000 {
            // "µ" is two bytes
            w -= 1;
            buf[w..w + 2].copy_from_slice("µ".as_bytes());
            3
        } else {
            buf[w] = b'm';
            6
        };
        u = frac(&mut buf, &mut w, u, prec);
        int(&mut buf, &mut w, u);
    } else {
        w -= 1;
        buf[w] = b's';
        u = frac(&mut buf, &mut w, u, 9);
        int(&mut buf, &mut w, u % 60);
        u /= 60;
        if u > 0 {
            w -= 1;
            buf[w] = b'm';
            int(&mut buf, &mut w, u % 60);
            u /= 60;
            if u > 0 {
                w -= 1;
                buf[w] = b'h';
                int(&mut buf, &mut w, u);
            }
        }
    }
    if neg {
        w -= 1;
        buf[w] = b'-';
    }
    String::from_utf8_lossy(&buf[w..]).into_owned()
}

fn leading_fraction(s: &str) -> (u64, f64, &str) {
    let b = s.as_bytes();
    let mut i = 0;
    let mut x: u64 = 0;
    let mut scale = 1.0;
    let mut overflow = false;
    while i < b.len() && b[i].is_ascii_digit() {
        if !overflow {
            if x > (i64::MAX as u64) / 10 {
                overflow = true;
            } else {
                let y = x * 10 + u64::from(b[i] - b'0');
                if y > 1 << 63 {
                    overflow = true;
                } else {
                    x = y;
                    scale *= 10.0;
                }
            }
        }
        i += 1;
    }
    (x, scale, &s[i..])
}

/// `time.ParseDuration`.
pub fn parse_duration(orig: &str) -> Result<i64, String> {
    let invalid = || format!("time: invalid duration {}", quote(orig));
    let mut s = orig;
    let mut d: u64 = 0;
    let mut neg = false;
    if let Some(c) = s.as_bytes().first()
        && (*c == b'-' || *c == b'+')
    {
        neg = *c == b'-';
        s = &s[1..];
    }
    if s == "0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(invalid());
    }
    while !s.is_empty() {
        let c = s.as_bytes()[0];
        if !(c == b'.' || c.is_ascii_digit()) {
            return Err(invalid());
        }
        let pl = s.len();
        let (mut v, rest) = leading_int(s).ok_or_else(invalid)?;
        s = rest;
        let pre = pl != s.len();
        let mut post = false;
        let (mut f, mut scale) = (0u64, 1.0f64);
        if s.starts_with('.') {
            s = &s[1..];
            let pl = s.len();
            let (ff, sc, rest) = leading_fraction(s);
            f = ff;
            scale = sc;
            s = rest;
            post = pl != s.len();
        }
        if !pre && !post {
            return Err(invalid());
        }
        let i = s
            .bytes()
            .position(|c| c == b'.' || c.is_ascii_digit())
            .unwrap_or(s.len());
        if i == 0 {
            return Err(format!("time: missing unit in duration {}", quote(orig)));
        }
        let u = &s[..i];
        s = &s[i..];
        let unit: u64 = match u {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return Err(format!("time: unknown unit {} in duration {}", quote(u), quote(orig))),
        };
        if v > (1u64 << 63) / unit {
            return Err(invalid());
        }
        v *= unit;
        if f > 0 {
            v += (f as f64 * (unit as f64 / scale)) as u64;
            if v > 1 << 63 {
                return Err(invalid());
            }
        }
        d += v;
        if d > 1 << 63 {
            return Err(invalid());
        }
    }
    if neg {
        return Ok((d as i64).wrapping_neg());
    }
    if d > i64::MAX as u64 {
        return Err(invalid());
    }
    Ok(d as i64)
}

/// `Duration.Round`.
pub fn duration_round(d: i64, m: i64) -> i64 {
    if m <= 0 {
        return d;
    }
    let mut r = d % m;
    if d < 0 {
        r = -r;
        if less_than_half(r, m) {
            return d + r;
        }
        let d1 = d.wrapping_sub(m).wrapping_add(r);
        return if d1 < d { d1 } else { i64::MIN };
    }
    if less_than_half(r, m) {
        return d - r;
    }
    let d1 = d.wrapping_add(m).wrapping_sub(r);
    if d1 > d { d1 } else { i64::MAX }
}
