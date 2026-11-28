//! The request as the Go `*dns.Msg` CoreDNS hands to templates
//! (`github.com/miekg/dns` v1.1.73), with the `String` forms of the
//! message, header, question, records and EDNS0 options.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::rc::Rc;

use kerndns_core::proto::op::{Message, MessageType};
use kerndns_core::proto::rr::{RData, Record, RecordType};
use kerndns_core::proto::serialize::binary::{BinDecodable, BinEncodable, BinEncoder, NameEncoding};

/// `dns.Question`.
#[derive(Debug, Clone)]
pub struct Question {
    /// The name as sent, fully qualified.
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

impl Question {
    /// `(*dns.Question).String()`.
    pub fn go_string(&self) -> String {
        format!(
            ";{}\t{}\t {}",
            self.name,
            class_to_string(self.qclass),
            type_to_string(self.qtype)
        )
    }
}

/// `dns.Class(c).String()`.
pub fn class_to_string(c: u16) -> String {
    match c {
        1 => "IN".into(),
        2 => "CS".into(),
        3 => "CH".into(),
        4 => "HS".into(),
        254 => "NONE".into(),
        255 => "ANY".into(),
        n => format!("CLASS{n}"),
    }
}

/// `dns.Type(t).String()`.
pub fn type_to_string(t: u16) -> String {
    match RecordType::from(t) {
        RecordType::Unknown(n) => format!("TYPE{n}"),
        rt => rt.to_string(),
    }
}

fn opcode_to_string(o: i64) -> &'static str {
    match o {
        0 => "QUERY",
        1 => "IQUERY",
        2 => "STATUS",
        4 => "NOTIFY",
        5 => "UPDATE",
        _ => "",
    }
}

fn rcode_to_string(r: i64) -> &'static str {
    match r {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        11 => "DSOTYPENI",
        16 => "BADSIG",
        17 => "BADKEY",
        18 => "BADTIME",
        19 => "BADMODE",
        20 => "BADNAME",
        21 => "BADALG",
        22 => "BADTRUNC",
        23 => "BADCOOKIE",
        _ => "",
    }
}

/// `dns.MsgHdr`.
#[derive(Debug, Clone, Default)]
pub struct MsgHdr {
    pub id: u16,
    pub response: bool,
    pub opcode: i64,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub zero: bool,
    pub authenticated_data: bool,
    pub checking_disabled: bool,
    pub rcode: i64,
}

impl MsgHdr {
    pub fn go_string(&self) -> String {
        let mut s = format!(
            ";; opcode: {}, status: {}, id: {}\n;; flags:",
            opcode_to_string(self.opcode),
            rcode_to_string(self.rcode),
            self.id
        );
        for (on, f) in [
            (self.response, " qr"),
            (self.authoritative, " aa"),
            (self.truncated, " tc"),
            (self.recursion_desired, " rd"),
            (self.recursion_available, " ra"),
            (self.zero, " z"),
            (self.authenticated_data, " ad"),
            (self.checking_disabled, " cd"),
        ] {
            if on {
                s.push_str(f);
            }
        }
        s.push(';');
        s
    }
}

/// `dns.Msg`.
#[derive(Debug, Clone, Default)]
pub struct Msg {
    pub hdr: MsgHdr,
    pub question: Vec<Question>,
    pub answer: Vec<Rc<Rr>>,
    pub ns: Vec<Rc<Rr>>,
    pub extra: Vec<Rc<Rr>>,
}

impl Msg {
    /// `(*dns.Msg).IsEdns0()`: the last OPT record of the additional section.
    pub fn is_edns0(&self) -> Option<Rc<Rr>> {
        self.extra.iter().rev().find(|r| r.rrtype == 41).cloned()
    }

    pub fn go_string(&self) -> String {
        let mut s = self.hdr.go_string() + " ";
        let update = self.hdr.opcode == 5;
        let names = if update {
            ["ZONE", "PREREQ", "UPDATE", "ADDITIONAL"]
        } else {
            ["QUERY", "ANSWER", "AUTHORITY", "ADDITIONAL"]
        };
        let _ = writeln!(
            s,
            "{}: {}, {}: {}, {}: {}, {}: {}",
            names[0],
            self.question.len(),
            names[1],
            self.answer.len(),
            names[2],
            self.ns.len(),
            names[3],
            self.extra.len()
        );
        let opt = self.is_edns0();
        if let Some(o) = &opt {
            s += &(o.go_string() + "\n");
        }
        if !self.question.is_empty() {
            s += if update {
                "\n;; ZONE SECTION:\n"
            } else {
                "\n;; QUESTION SECTION:\n"
            };
            for q in &self.question {
                s += &(q.go_string() + "\n");
            }
        }
        for (rrs, head, uhead) in [
            (&self.answer, "\n;; ANSWER SECTION:\n", "\n;; PREREQUISITE SECTION:\n"),
            (&self.ns, "\n;; AUTHORITY SECTION:\n", "\n;; UPDATE SECTION:\n"),
        ] {
            if !rrs.is_empty() {
                s += if update { uhead } else { head };
                for r in rrs {
                    s += &(r.go_string() + "\n");
                }
            }
        }
        if !self.extra.is_empty() && (opt.is_none() || self.extra.len() > 1) {
            s += "\n;; ADDITIONAL SECTION:\n";
            for r in &self.extra {
                if r.rrtype != 41 {
                    s += &(r.go_string() + "\n");
                }
            }
        }
        s
    }

    /// The Go message of a request.
    pub fn from_message(m: &Message) -> Msg {
        let h = &m.metadata;
        let ext = m.edns.as_ref().map(|e| i64::from(e.rcode_high()) << 4).unwrap_or(0);
        let hdr = MsgHdr {
            id: h.id,
            response: h.message_type == MessageType::Response,
            opcode: u8::from(h.op_code).into(),
            authoritative: h.authoritative,
            truncated: h.truncation,
            recursion_desired: h.recursion_desired,
            recursion_available: h.recursion_available,
            zero: false,
            authenticated_data: h.authentic_data,
            checking_disabled: h.checking_disabled,
            rcode: (i64::from(u16::from(h.response_code)) & 0xf) | ext,
        };
        let question = m
            .queries
            .iter()
            .map(|q| Question {
                name: fqdn(q.name().to_ascii()),
                qtype: q.query_type().into(),
                qclass: q.query_class().into(),
            })
            .collect();
        let rrs = |l: &[Record]| l.iter().map(|r| Rc::new(Rr::from_record(r))).collect::<Vec<_>>();
        let mut extra = rrs(&m.additionals);
        if let Some(e) = &m.edns {
            let options: Vec<Edns0> = e
                .options()
                .as_ref()
                .iter()
                .map(|(code, o)| {
                    let data = Vec::<u8>::try_from(o).unwrap_or_default();
                    Edns0::from_wire(u16::from(*code), &data)
                })
                .collect();
            let rdlength = options.iter().map(|o| 4 + o.wire_len()).sum::<usize>();
            let flags = u32::from(u16::from(*e.flags()));
            extra.push(Rc::new(Rr {
                name: ".".into(),
                rrtype: 41,
                class: e.max_payload(),
                ttl: (u32::from(e.rcode_high()) << 24) | (u32::from(e.version()) << 16) | flags,
                rdlength: rdlength as u16,
                body: Body::Opt(options.into_iter().map(Rc::new).collect()),
            }));
        }
        if let Some(sig) = &m.signature {
            let r: Record = (**sig).clone().into_record_of_rdata();
            extra.push(Rc::new(Rr::from_record(&r)));
        }
        Msg {
            hdr,
            question,
            answer: rrs(&m.answers),
            ns: rrs(&m.authorities),
            extra,
        }
    }
}

fn fqdn(mut s: String) -> String {
    if !s.ends_with('.') {
        s.push('.');
    }
    s
}

/// The type-specific part of a record.
#[derive(Debug, Clone)]
pub enum Body {
    A(Vec<u8>),
    Aaaa(Vec<u8>),
    /// CNAME, NS, PTR, DNAME: the field name and the target.
    Name(&'static str, String),
    Mx(u16, String),
    /// Escaped character strings (`dns.TXT.Txt`).
    Txt(Vec<String>),
    Srv(u16, u16, u16, String),
    Soa {
        ns: String,
        mbox: String,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minttl: u32,
    },
    Opt(Vec<Rc<Edns0>>),
    /// Other types: the Go type name and the rdata in presentation format.
    Other(String, String),
}

/// A record (`dns.RR`), with its header (`dns.RR_Header`).
#[derive(Debug, Clone)]
pub struct Rr {
    pub name: String,
    pub rrtype: u16,
    pub class: u16,
    pub ttl: u32,
    pub rdlength: u16,
    pub body: Body,
}

/// miekg's escaping of a character-string's bytes.
fn escape_txt(b: &[u8]) -> String {
    let mut s = String::new();
    for &c in b {
        match c {
            b'"' | b'\\' => {
                s.push('\\');
                s.push(c as char);
            }
            c if !(b' '..=b'~').contains(&c) => {
                let _ = write!(s, "\\{c:03}");
            }
            c => s.push(c as char),
        }
    }
    s
}

/// `net.IP.String()`.
pub fn ip_string(ip: &[u8]) -> String {
    match ip.len() {
        0 => "<nil>".into(),
        4 => Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]).to_string(),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(ip);
            let v6 = Ipv6Addr::from(a);
            match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            }
        }
        _ => {
            let mut s = String::from("?");
            for b in ip {
                let _ = write!(s, "{b:02x}");
            }
            s
        }
    }
}

impl Rr {
    fn from_record(r: &Record) -> Rr {
        // uncompressed, as miekg packs (Compress is false)
        let mut buf = Vec::new();
        let mut enc = BinEncoder::new(&mut buf);
        enc.set_name_encoding(NameEncoding::Uncompressed);
        let rdlength = r.data.emit(&mut enc).map(|_| buf.len()).unwrap_or(0) as u16;
        let n = |name: &kerndns_core::proto::rr::Name| fqdn(name.to_ascii());
        let body = match &r.data {
            RData::A(a) => Body::A(a.0.octets().to_vec()),
            RData::AAAA(a) => Body::Aaaa(a.0.octets().to_vec()),
            RData::CNAME(c) => Body::Name("Target", n(&c.0)),
            RData::NS(c) => Body::Name("Ns", n(&c.0)),
            RData::PTR(c) => Body::Name("Ptr", n(&c.0)),
            RData::MX(m) => Body::Mx(m.preference, n(&m.exchange)),
            RData::TXT(t) => Body::Txt(t.txt_data.iter().map(|s| escape_txt(s)).collect()),
            RData::SRV(s) => Body::Srv(s.priority, s.weight, s.port, n(&s.target)),
            RData::Unknown { code, rdata } if *code == RecordType::DNAME => {
                match kerndns_core::proto::rr::Name::from_bytes(&rdata.anything) {
                    Ok(t) => Body::Name("Target", n(&t)),
                    Err(_) => Body::Other("dns.DNAME".into(), String::new()),
                }
            }
            RData::SOA(s) => Body::Soa {
                ns: n(&s.mname),
                mbox: n(&s.rname),
                serial: s.serial,
                refresh: s.refresh as u32,
                retry: s.retry as u32,
                expire: s.expire as u32,
                minttl: s.minimum,
            },
            d => {
                let t = match r.record_type() {
                    RecordType::Unknown(_) => "RFC3597".to_string(),
                    t => t.to_string(),
                };
                Body::Other(format!("dns.{t}"), d.to_string())
            }
        };
        Rr {
            name: n(&r.name),
            rrtype: r.record_type().into(),
            class: r.dns_class.into(),
            ttl: r.ttl,
            rdlength,
            body,
        }
    }

    /// The Go type name without the pointer (`dns.A`).
    pub fn type_name(&self) -> String {
        match &self.body {
            Body::A(_) => "dns.A".into(),
            Body::Aaaa(_) => "dns.AAAA".into(),
            Body::Name("Target", _) if self.rrtype == 39 => "dns.DNAME".into(),
            Body::Name("Target", _) => "dns.CNAME".into(),
            Body::Name("Ns", _) => "dns.NS".into(),
            Body::Name(..) => "dns.PTR".into(),
            Body::Mx(..) => "dns.MX".into(),
            Body::Txt(_) => "dns.TXT".into(),
            Body::Srv(..) => "dns.SRV".into(),
            Body::Soa { .. } => "dns.SOA".into(),
            Body::Opt(_) => "dns.OPT".into(),
            Body::Other(t, _) => t.clone(),
        }
    }

    /// `(*dns.RR_Header).String()`.
    pub fn header_string(&self) -> String {
        let mut s = String::new();
        if self.rrtype == 41 {
            s.push(';');
        }
        let _ = write!(
            s,
            "{}\t{}\t{}\t{}\t",
            self.name,
            self.ttl,
            class_to_string(self.class),
            type_to_string(self.rrtype)
        );
        s
    }

    pub fn udp_size(&self) -> u16 {
        self.class
    }

    pub fn do_bit(&self) -> bool {
        self.ttl & 0x8000 != 0
    }

    pub fn co_bit(&self) -> bool {
        self.ttl & 0x4000 != 0
    }

    pub fn version(&self) -> u8 {
        (self.ttl >> 16) as u8
    }

    pub fn extended_rcode(&self) -> i64 {
        i64::from((self.ttl >> 24) as u8) << 4
    }

    pub fn z(&self) -> u16 {
        (self.ttl & 0x3fff) as u16
    }

    /// The length `(*dns.Msg).Len()` counts for the record: miekg counts
    /// TXT strings in their escaped form.
    pub fn go_len(&self) -> i64 {
        let name = if self.name == "." {
            1
        } else {
            self.name.len() as i64 + 1
        };
        let extra: i64 = match &self.body {
            Body::Txt(t) => t.iter().map(|s| s.len() as i64 - unescaped_len(s)).sum(),
            _ => 0,
        };
        name + 10 + i64::from(self.rdlength) + extra
    }

    /// `String()` of the record.
    pub fn go_string(&self) -> String {
        let h = self.header_string();
        match &self.body {
            Body::A(ip) => h + &ip_string(ip),
            Body::Aaaa(ip) => {
                if ip.len() == 16 && ip[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
                    h + "::ffff:" + &ip_string(ip)
                } else {
                    h + &ip_string(ip)
                }
            }
            Body::Name(_, t) => h + t,
            Body::Mx(p, m) => format!("{h}{p} {m}"),
            Body::Txt(t) => {
                let parts: Vec<String> = t.iter().map(|s| format!("\"{s}\"")).collect();
                h + &parts.join(" ")
            }
            Body::Srv(p, w, port, t) => format!("{h}{p} {w} {port} {t}"),
            Body::Soa {
                ns,
                mbox,
                serial,
                refresh,
                retry,
                expire,
                minttl,
            } => format!("{h}{ns} {mbox} {serial} {refresh} {retry} {expire} {minttl}"),
            Body::Opt(opts) => {
                let mut s = format!("\n;; OPT PSEUDOSECTION:\n; EDNS: version {}; flags:", self.version());
                if self.do_bit() {
                    s += " do";
                }
                if self.co_bit() {
                    s += " co";
                }
                s += "; ";
                if self.z() != 0 {
                    let _ = write!(s, "MBZ: 0x{:04x}, ", self.z());
                }
                let _ = write!(s, "udp: {}", self.udp_size());
                for o in opts {
                    let label = match o.as_ref() {
                        Edns0::Nsid(_) => "NSID",
                        Edns0::Subnet { .. } => "SUBNET",
                        Edns0::Cookie(_) => "COOKIE",
                        Edns0::Padding(_) => "PADDING",
                        Edns0::Ede(..) => "EDE",
                        Edns0::Local(..) => "LOCAL OPT",
                    };
                    let _ = write!(s, "\n; {label}: {}", o.go_string());
                    if let Edns0::Nsid(hex) = o.as_ref() {
                        let bytes = hex_decode(hex);
                        let r: String = bytes.iter().map(|c| format!("({})", *c as char)).collect();
                        let _ = write!(s, "  {r}");
                    }
                }
                s
            }
            Body::Other(_, rdata) => h + rdata,
        }
    }
}

/// The number of bytes an escaped character-string stands for.
fn unescaped_len(s: &str) -> i64 {
    let b = s.as_bytes();
    let (mut i, mut n) = (0, 0);
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(u8::is_ascii_digit) {
            i += 4;
        } else if b[i] == b'\\' {
            i += 2;
        } else {
            i += 1;
        }
        n += 1;
    }
    n
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .filter_map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|c| format!("{c:02x}")).collect()
}

/// An EDNS0 option (`dns.EDNS0`), as miekg unpacks it.
#[derive(Debug, Clone)]
pub enum Edns0 {
    /// `EDNS0_NSID`: the payload in hex.
    Nsid(String),
    /// `EDNS0_SUBNET`.
    Subnet {
        family: u16,
        source_netmask: u8,
        source_scope: u8,
        address: Vec<u8>,
    },
    /// `EDNS0_COOKIE`: the cookie in hex.
    Cookie(String),
    /// `EDNS0_PADDING`.
    Padding(Vec<u8>),
    /// `EDNS0_EDE`: info code and extra text.
    Ede(u16, String),
    /// `EDNS0_LOCAL` (and the options miekg has other types for).
    Local(u16, Vec<u8>),
}

impl Edns0 {
    fn from_wire(code: u16, data: &[u8]) -> Edns0 {
        match code {
            3 => Edns0::Nsid(hex(data)),
            8 if data.len() >= 4 => {
                let family = u16::from_be_bytes([data[0], data[1]]);
                let addr = &data[4..];
                let address = match family {
                    1 => {
                        let mut a = [0u8; 4];
                        for (i, b) in addr.iter().take(4).enumerate() {
                            a[i] = *b;
                        }
                        let mut v = vec![0u8; 10];
                        v.extend_from_slice(&[0xff, 0xff]);
                        v.extend_from_slice(&a);
                        v
                    }
                    2 => {
                        let mut a = vec![0u8; 16];
                        for (i, b) in addr.iter().take(16).enumerate() {
                            a[i] = *b;
                        }
                        a
                    }
                    _ => Vec::new(),
                };
                Edns0::Subnet {
                    family,
                    source_netmask: data[2],
                    source_scope: data[3],
                    address,
                }
            }
            10 => Edns0::Cookie(hex(data)),
            12 => Edns0::Padding(data.to_vec()),
            15 if data.len() >= 2 => Edns0::Ede(
                u16::from_be_bytes([data[0], data[1]]),
                String::from_utf8_lossy(&data[2..]).into_owned(),
            ),
            _ => Edns0::Local(code, data.to_vec()),
        }
    }

    fn wire_len(&self) -> usize {
        match self {
            Edns0::Nsid(h) | Edns0::Cookie(h) => h.len() / 2,
            Edns0::Subnet {
                source_netmask, family, ..
            } => {
                4 + if *family == 0 {
                    0
                } else {
                    usize::from(*source_netmask).div_ceil(8)
                }
            }
            Edns0::Padding(b) | Edns0::Local(_, b) => b.len(),
            Edns0::Ede(_, t) => 2 + t.len(),
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Edns0::Nsid(_) => "dns.EDNS0_NSID",
            Edns0::Subnet { .. } => "dns.EDNS0_SUBNET",
            Edns0::Cookie(_) => "dns.EDNS0_COOKIE",
            Edns0::Padding(_) => "dns.EDNS0_PADDING",
            Edns0::Ede(..) => "dns.EDNS0_EDE",
            Edns0::Local(..) => "dns.EDNS0_LOCAL",
        }
    }

    /// `Option()`.
    pub fn code(&self) -> u16 {
        match self {
            Edns0::Nsid(_) => 3,
            Edns0::Subnet { .. } => 8,
            Edns0::Cookie(_) => 10,
            Edns0::Padding(_) => 12,
            Edns0::Ede(..) => 15,
            Edns0::Local(c, _) => *c,
        }
    }

    pub fn go_string(&self) -> String {
        match self {
            Edns0::Nsid(h) | Edns0::Cookie(h) => h.clone(),
            Edns0::Subnet {
                source_netmask,
                source_scope,
                address,
                ..
            } => {
                let a = if address.is_empty() {
                    "<nil>".to_string()
                } else if address.len() == 4
                    || (address.len() == 16 && address[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff])
                {
                    ip_string(address)
                } else {
                    format!("[{}]", ip_string(address))
                };
                format!("{a}/{source_netmask}/{source_scope}")
            }
            Edns0::Padding(b) => b.iter().map(|c| format!("{c:02X}")).collect(),
            Edns0::Ede(code, text) => {
                let mut info = code.to_string();
                if let Some(s) = ede_name(*code) {
                    let _ = write!(info, " ({s})");
                }
                format!("{info}: ({text})")
            }
            Edns0::Local(code, data) => format!("{code}:0x{}", hex(data)),
        }
    }
}

/// `dns.ExtendedErrorCodeToString`.
fn ede_name(code: u16) -> Option<&'static str> {
    const NAMES: [&str; 31] = [
        "Other",
        "Unsupported DNSKEY Algorithm",
        "Unsupported DS Digest Type",
        "Stale Answer",
        "Forged Answer",
        "DNSSEC Indeterminate",
        "DNSSEC Bogus",
        "Signature Expired",
        "Signature Not Yet Valid",
        "DNSKEY Missing",
        "RRSIGs Missing",
        "No Zone Key Bit Set",
        "NSEC Missing",
        "Cached Error",
        "Not Ready",
        "Blocked",
        "Censored",
        "Filtered",
        "Prohibited",
        "Stale NXDOMAIN Answer",
        "Not Authoritative",
        "Not Supported",
        "No Reachable Authority",
        "Network Error",
        "Invalid Data",
        "Signature Expired Before Valid",
        "Too Early",
        "Unsupported NSEC3 Iterations Value",
        "Unable To Conform To Policy",
        "Synthesized",
        "Invalid Query Type",
    ];
    NAMES.get(usize::from(code)).copied()
}
