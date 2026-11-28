//! Ported from `plugin/dnssec/*_test.go`, plus checks that every signature
//! verifies (hickory's DNSSEC verifier) for each supported algorithm.

use std::path::Path;

use kerndns_core::corefile::{Dispenser, parse as parse_corefile};
use kerndns_core::proto::dnssec::Verifier;
use kerndns_core::proto::dnssec::rdata::{DNSKEY, DNSSECRData, RRSIG};
use kerndns_core::proto::op::{Edns, Message, MessageType, OpCode, Query};
use kerndns_core::{BlockConfig, CaptureWriter, Hooks, ZoneAddr, result_rcode};

use super::*;
use crate::file::zonefile::new_rr;
use crate::testutil::{TempDir, with_controller};

const SERVER: &str = "dns//.";

// Keys from plugin/dnssec/dnssec_test.go.
const PUB_KEY: &str = "miek.nl. IN DNSKEY 257 3 13 0J8u0XJ9GNGFEBXuAmLu04taHG4BXPP3gwhetiOUMnGA+x09nqzgF5IY OyjWB7N3rXqQbnOSILhH1hnuyh7mmA==";
const PRIV_KEY: &str = "Private-key-format: v1.3
Algorithm: 13 (ECDSAP256SHA256)
PrivateKey: /4BZk8AFvyW5hL3cOLSVxIp1RTqHSAEloWUxj86p3gs=
Created: 20160423195532
Publish: 20160423195532
Activate: 20160423195532
";
const DS_KEY: &str = "miek.nl. IN DS 18512 13 2 D4E806322598BC97A003EF1ACDFF352EEFF7B42DBB0D41B8224714C36AEF08D9";
const PUB_KEY1: &str = "example.org. IN DNSKEY 257 3 13 tVRWNSGpHZbCi7Pr7OmbADVUO3MxJ0Lb8Lk3o/HBHqCxf5K/J50lFqRa 98lkdAIiFOVRy8LyMvjwmxZKwB5MNw==";
const PRIV_KEY1: &str = "Private-key-format: v1.3
Algorithm: 13 (ECDSAP256SHA256)
PrivateKey: i8j4OfDGT8CQt24SDwLz2hg9yx4qKOEOh1LvbAuSp1c=
Created: 20160423211746
Publish: 20160423211746
Activate: 20160423211746
";

// A 2048-bit RSASHA256 key for cluster.local (made with ldns-keygen), which
// ring signs with.
const CLUSTER_PUB: &str = "; This is a zone-signing key, keyid 65355, for cluster.local.
cluster.local.\tIN\tDNSKEY\t256 3 8 AwEAAbH+wGuQf1EbwPU8uTJmVOLGfPkPeiNGFRczzJoINvClwB8Nnf+qFfMdYu8ORk1qaSJmg/v4o4sCYDWd9WKdFzg/2qdMPhe0ma/Nu/C1NJTmluZLVXXbEH3bWMFdc4ZD7UfGSZDCYysaV3efvkHCdQm1brTAUJ5ATyRaAeVzLNzrf03M7X1sTHOezvkI92v+VXqze7jMVgwQe+hUV+xBUpx3JHKa8s0RzOXI5F5/vGlWyXpwY6ujXIKzJDVoUKXeGuU2trVVdrHJMhTCzPnMZ5/t7NqLiSu8fhOyDQ/JVN6JAvE7k73SHGJM9To6nkPng/iNZetKIe1Vclw44LhTKZc= ;{id = 65355 (zsk), size = 2048b}
";
const CLUSTER_PRIV: &str = "Private-key-format: v1.2
Algorithm: 8 (RSASHA256)
Modulus: sf7Aa5B/URvA9Ty5MmZU4sZ8+Q96I0YVFzPMmgg28KXAHw2d/6oV8x1i7w5GTWppImaD+/ijiwJgNZ31Yp0XOD/ap0w+F7SZr8278LU0lOaW5ktVddsQfdtYwV1zhkPtR8ZJkMJjKxpXd5++QcJ1CbVutMBQnkBPJFoB5XMs3Ot/TcztfWxMc57O+Qj3a/5VerN7uMxWDBB76FRX7EFSnHckcpryzRHM5cjkXn+8aVbJenBjq6NcgrMkNWhQpd4a5Ta2tVV2sckyFMLM+cxnn+3s2ouJK7x+E7IND8lU3okC8TuTvdIcYkz1OjqeQ+eD+I1l60oh7VVyXDjguFMplw==
PublicExponent: AQAB
PrivateExponent: N0ZlewHkh8uWoJG68WvV8JazOKUVyN56rjnnz+29If5XK02PQ1YOevElSBemvWPOQmCTnCwanZCfUAc9rOIb09wAivOiVLpA/9dkBdw/9/2j3uCGKZNeC7eSWHos5gUyKpfpQIsdQMVtZDi3XLSGo/0z4+3VG0/dQ+yvqhGaXQBAa4D6pI3RVDCEaJw2PBk9XJFzKPcKClX5A/t3nDxc3r8c1bdnqOTH97v6vPsnf4ZUTMLxa7JPOOVFgellaJzSg1h42EnGD2r7+rOc40To4LBPSMri1oC4D6K6r3GLhzcNs8Jo72+mZ1bKZnHVLxLn3EoiRSBhdJRjqAqQf1DAAQ==
Prime1: 2jN4c2jMn7vk37Lc01zKGFeAhkjI3NvKPeExjlV9yReV/QKUxepp/Esredkec3bHbzbgrDLM7yS11M3qRcJQZDAd6m7ntkpeWLPdCX5b8LjRKZj3fzIDEhvTi3kyFIJwUO5OoBNCqBnyYl4ZH4mGL+DbDkOKE6DBdVfAPwWu2lc=
Prime2: 0NRGT78vGPgbCLgTmhfdYK/krD/8ZD2OpykXkoxzHun2I/SZh3KZg8RtSMxZlK/4j/X8azZgJsk0Eoi2tIYkUN5q9YX+RocAcQ4vh589mD29KmMPdwouxe0RF+aJoQ35108zbwOcD11R5dAaTgMiP1+FR1zZVODU5Bs8WR7nIsE=
Exponent1: xDJjq+Ifm8EnGr2JMcPNM/X56sSnV2+JefpyxLi6UYaTptwbSZptkh1FClrftpKm4KlHe45yFtW7aY19iRwfjPZ278SpNI/KJZgUt+SWZuzHpc+VOxmNCUtb+50OGsLumtase+LVnLE38JsLm//cWFCmpzyzetKhIRG2GvTRNCE=
Exponent2: wQIxKiutwAowElLv6w/7kA2B8KIDCDLM0jrsioo9LGlZEcpUzBdjQ6Icz5fvg7lQpt3Xus+69p4n/qlVFGyWzBeGC/8YEN9dzSArVdIb/8WwPKjp9j/3EwAVOF3e/ngIXrPY+dYAO0MpGprIdSn4UVJbwKVUSVqz6VAy6rvhLQE=
Coefficient: wZlJV3f7vlfmYNXa6aDhP2Tv+28zU33nchxNk4RTTXavSHyfXoNYVN9WJ9767pMJJHvYFILZs636qiRl4OnoyutLtNhgu5oynuRFOw2zaJpDYMzHoyjVeaeXOkljuRt99qs+esfyCjPHagcn8hEAWicB8nAKw3CaKwhf9OSq07I=
";

// The setup_test.go key: RSASHA1, 1024 bits, which RustCrypto's rsa signs
// with.
const RSASHA1_PUB: &str = "cluster.local. IN DNSKEY 256 3 5 AwEAAcFpDv+Cb23kFJowu+VU++b2N1uEHi6Ll9H0BzLasFOdJjEEclCO q/KlD4682vOMXxJNN8ZwOyiCa7Y0TEYqSwWvhHyn3bHCwuy4I6fss4Wd 7Y9dU+6QTgJ8LimGG40Iizjc9zqoU8Q+q81vIukpYWOHioHoY7hsWBvS RSlzDJk3";
const RSASHA1_PRIV: &str = "Private-key-format: v1.3
Algorithm: 5 (RSASHA1)
Modulus: wWkO/4JvbeQUmjC75VT75vY3W4QeLouX0fQHMtqwU50mMQRyUI6r8qUPjrza84xfEk03xnA7KIJrtjRMRipLBa+EfKfdscLC7Lgjp+yzhZ3tj11T7pBOAnwuKYYbjQiLONz3OqhTxD6rzW8i6SlhY4eKgehjuGxYG9JFKXMMmTc=
PublicExponent: AQAB
PrivateExponent: K5XyZFBPrjMVFX5gCZlyPyVDamNGrfSVXSIiMSqpS96BSdCXtmHAjCj4bZFPwkzi6+vs4tJN8p4ZifEVM0a6qwPZyENBrc2qbsweOXE6l8BaPVWFX30xvVRzGXuNtXxlBXE17zoHty5r5mRyRou1bc2HUS5otdkEjE30RiocQVk=
Prime1: 7RRFUxaZkVNVH1DaT/SV5Sb8kABB389qLwU++argeDCVf+Wm9BBlTrsz2U6bKlfpaUmYZKtCCd+CVxqzMyuu0w==
Prime2: 0NiY3d7Fa08IGY9L4TaFc02A721YcDNBBf95BP31qGvwnYsLFM/1xZwaEsIjohg8g+m/GpyIlvNMbK6pywIVjQ==
Exponent1: XjXO8pype9mMmvwrNNix9DTQ6nxfsQugW30PMHGZ78kGr6NX++bEC0xS50jYWjRDGcbYGzD+9iNujSScD3qNZw==
Exponent2: wkoOhLIfhUIj7etikyUup2Ld5WAbW15DSrotstg0NrgcQ+Q7reP96BXeJ79WeREFE09cyvv/EjdLzPv81/CbbQ==
Coefficient: ah4LL0KLTO8kSKHK+X9Ud8grYi94QSNdbX11ge/eFcS/41QhDuZRTAFv4y0+IG+VWd+XzojLsQs+jzLe5GzINg==
";

// More algorithms, made with ldns-keygen (test keys only).
const P384_PUB: &str = "example.org.\tIN\tDNSKEY\t256 3 14 Vo9zE4ysbZOQkO2y1PFinYlCMFyXm1ZI+kjp+kanLoJiPnZWJ5LGYAGYwU5pWOKhmEzKlNUKb/7Rn0B9MVObwwfXcP2uAYno+7aR3xVvpBYJsW69etFYuuwZuE487y6E";
const P384_PRIV: &str = "Private-key-format: v1.2
Algorithm: 14 (ECDSAP384SHA384)
PrivateKey: swdhwSzfqTduTPk6EgMFswnDp2jn+gK3gGYknI4pvlGSZ5YpIFA2oga0iHVx7YVN
";
const ED25519_PUB: &str = "example.org.\tIN\tDNSKEY\t256 3 15 tRdt+dquIxHMBoo378Q8eC5e/G9f3ERwPDlk5jyFyKE=";
const ED25519_PRIV: &str = "Private-key-format: v1.2
Algorithm: 15 (ED25519)
PrivateKey: JArcRPMJg92m1QmxFtFPMRHJ0ZfvAwXwblUdS9/9J4E=
";
const RSASHA512_PUB: &str = "example.org.\tIN\tDNSKEY\t256 3 10 AwEAAclVCL+qrbm2lQqmQeaGwRFTC9vCNQsfCvGA5F0B/EAj9MbUv1Q1FGr7T+pmuNGixoSKNyAVIITh15VIhG5DI9CFObU/yY8uiK5zNwmb7cgsEXG3RYCLCwH9P0/tRWfJPttRET9uqnvzGiqJFNWNO/RR7HCUQEJO8ah3U0yT8GEEDiKIQVeYJOrcHUPqs9ZunBYpfrvA+Nw0zO8R/ezT/E1manFTCmw0N28HcTs7k8bjAwP48dP553BBgkGSFed4gvW5SGv1xOfg9B+jv85pwNQYRtMDpP8IeVwnXIkumODHxdjP2uH6yZ2h4Scygt3Y3OS2tPOnCKD5D4rbRou+bUM=";
const RSASHA512_PRIV: &str = "Private-key-format: v1.2
Algorithm: 10 (RSASHA512)
Modulus: yVUIv6qtubaVCqZB5obBEVML28I1Cx8K8YDkXQH8QCP0xtS/VDUUavtP6ma40aLGhIo3IBUghOHXlUiEbkMj0IU5tT/Jjy6IrnM3CZvtyCwRcbdFgIsLAf0/T+1FZ8k+21ERP26qe/MaKokU1Y079FHscJRAQk7xqHdTTJPwYQQOIohBV5gk6twdQ+qz1m6cFil+u8D43DTM7xH97NP8TWZqcVMKbDQ3bwdxOzuTxuMDA/jx0/nncEGCQZIV53iC9blIa/XE5+D0H6O/zmnA1BhG0wOk/wh5XCdciS6Y4MfF2M/a4frJnaHhJzKC3djc5La086cIoPkPittGi75tQw==
PublicExponent: AQAB
PrivateExponent: DgbkoyXrEKNN4v4OXVdKIEDe9KKlO28gPg8y2eAHiRh4N1ofMmi4UXPM75HUkpZ6qkVO7edK6rcpY/c3cs8usZp2mNAm5NjjIPRaA0tf17BqTrfsGbaWP787KABp838r5+/P+dFmA1i+m/QNBYvff3gttvI9P+FsKMaXgSBVgQy9hdpOiKXlXTglwOjB9nPqDEGllwdz5sIp4Pvin7/CtD6e92wrVwrssMTd7VWEDq3uqBmXbwegRsmvAiiLy/H9wKNvScn0pq4UfSM98P+8UtZWmVIZKfXwXi0+RysM8M6JWl84/noOejk7yMPI6NPtJrJems2wW1ILmV/RsiVXcQ==
Prime1: 98xCgG0H7EVPtzY2gcbutO20YBxEALDovsJawLjxutZzire4fuZghcoP37IXbPp+b/DNvpsFZ3cQPyCkkL45mXzp8ivUudfjVueeAmcIwaLAbFfbpI2cfsMalLkA9InnO3oBTEIYbmvopj+gAVq9MHg2TQDsaB+Gfg7LTWC+lc8=
Prime2: z/8K3Kv4Dk9YbSu6Fvf1Y/PiWI7VgJ+TVhmN4kh+p/Q9Qy9HosdMQITr+tFGKXqJR37Ne6ArmJ6XUJftEvtlKpYClfxUtkEQYxDKeRnpuaNYchquwjSyJ+SmQ+vpruNMETcxC6t8tcg48wb+ZXHK8FdyimteKglUk8KDvzJ0Qk0=
Exponent1: rbF9w+upLBKBiBj2KA27cRNV5jCp8hoPavdtCb4Zoy+DGe8h4cG2UtGKQvDgvsDvM6QFc9/R7+5jcvx8ngDY+x+2FMxodkQ/1MDR3zk9yA0++DK1gSjKU4iK70imxMKNVQF2O2/xFCWLlEzw6UIjbwA0f9Fv5KSEb4QLOZfgv70=
Exponent2: vKvk9ncn9BMVazIXA265MYmw8BPgp2QZCij0AycvfLqYN7FTkdym1n+8bzAWLNnyXOAxFMsdwLtbFsg5TNat1gttHRBe51PtwW8huug+kx4QxLBfhdq3IGjQSRxeRT35akReQO+1mE+fGRRm/y5Rn+IzDEyIhikgh0gSqgTiYKE=
Coefficient: mxgVq3b3YYrKKMQeIk5jyxAHpm5Ho14/mgg4eWPNk9lpzem2vo00vakmwg2xZrCUTxD8j0BJDTjL4AMeq3pRT/Qc4xxNaYA98C4ryHT0uSg+5A8krMsme5LkDF9VVklOh8tRAb/B3GFxPMZpkVzO70mRpuLa68ypimhgkbolKgQ=
";

fn key_from(public: &str, private: &str) -> Key {
    let record = new_rr(public).unwrap().unwrap();
    key::key_from_parts(record, private).unwrap()
}

fn new_key() -> Key {
    key_from(PUB_KEY, PRIV_KEY)
}

fn new_dnssec(zones: &[&str]) -> Dnssec {
    new_dnssec_keys(zones, vec![new_key()])
}

fn new_dnssec_keys(zones: &[&str], keys: Vec<Key>) -> Dnssec {
    Dnssec::new(
        zones.iter().map(|z| z.to_string()).collect(),
        keys,
        false,
        None,
        Arc::new(SigCache::new(DEFAULT_CAP)),
    )
}

fn rr(s: &str) -> Record {
    new_rr(s).unwrap().unwrap()
}

fn n(s: &str) -> Name {
    Name::from_ascii(s).unwrap()
}

fn msg(
    qname: Option<(&str, RecordType)>,
    rcode: ResponseCode,
    answer: &[&str],
    ns: &[&str],
    extra: &[&str],
) -> Message {
    let mut m = Message::new(0, MessageType::Response, OpCode::Query);
    if let Some((q, t)) = qname {
        m.add_query(Query::query(n(q), t));
    }
    m.metadata.response_code = rcode;
    m.answers = answer.iter().map(|s| rr(s)).collect();
    m.authorities = ns.iter().map(|s| rr(s)).collect();
    m.additionals = extra.iter().map(|s| rr(s)).collect();
    m
}

fn sign(d: &Dnssec, m: &mut Message, zone: &str) {
    d.sign_msg(m, zone, SystemTime::now(), SERVER);
}

fn sign_at(d: &Dnssec, m: &mut Message, zone: &str, now: SystemTime) {
    d.sign_msg(m, zone, now, SERVER);
}

/// `section`: does `rrs` hold exactly `n` RRSIGs?
fn section(rrs: &[Record], n: usize) -> bool {
    rrs.iter().filter(|r| r.record_type() == RecordType::RRSIG).count() == n
}

fn nsec_of(rrs: &[Record]) -> Option<&NSEC> {
    rrs.iter().find_map(|r| match &r.data {
        RData::DNSSEC(DNSSECRData::NSEC(x)) => Some(x),
        _ => None,
    })
}

fn rrsig_of(r: &Record) -> Option<&RRSIG> {
    match &r.data {
        RData::DNSSEC(DNSSECRData::RRSIG(s)) => Some(s),
        _ => None,
    }
}

fn bitmap(n: &NSEC) -> Vec<RecordType> {
    n.type_bit_maps().collect()
}

/// `correctNsecForDS`: NS, NSEC and RRSIG in the bitmap and no SOA.
fn correct_nsec_for_ds(n: &NSEC) -> bool {
    let b = bitmap(n);
    !b.contains(&RecordType::SOA)
        && [RecordType::NS, RecordType::NSEC, RecordType::RRSIG]
            .iter()
            .all(|t| b.contains(t))
}

/// Verify every RRSIG in every section of `m` against the RRset it covers
/// (in the same section) with the key whose tag it names.
fn verify_all(m: &Message, keys: &[Key]) -> usize {
    let mut verified = 0;
    for sec in [&m.answers, &m.authorities, &m.additionals] {
        for r in sec.iter() {
            let Some(sig) = rrsig_of(r) else { continue };
            let input = sig.input();
            let key = keys
                .iter()
                .find(|k| k.tag == input.key_tag)
                .unwrap_or_else(|| panic!("no key with tag {}", input.key_tag));
            let rrset: Vec<&Record> = sec
                .iter()
                .filter(|x| x.record_type() == input.type_covered && x.name == r.name)
                .collect();
            assert!(!rrset.is_empty(), "RRSIG {r} covers nothing");
            let dnskey: &DNSKEY = key.dnskey();
            dnskey
                .verify_rrsig(&r.name, r.dns_class, sig, rrset.into_iter())
                .unwrap_or_else(|e| panic!("RRSIG {r} does not verify: {e}"));
            let now = unix(SystemTime::now());
            assert!(key::validity_period(sig, now), "RRSIG {r} not valid now");
            verified += 1;
        }
    }
    verified
}

// black_lies_test.go

fn test_nxdomain_msg() -> Message {
    msg(
        Some(("ww.miek.nl.", RecordType::TXT)),
        ResponseCode::NXDomain,
        &[],
        &["miek.nl.\t1800\tIN\tSOA\tlinode.atoom.net. miek.miek.nl. 1461471181 14400 3600 604800 14400"],
        &[],
    )
}

fn test_success_msg() -> Message {
    msg(
        Some(("www.miek.nl.", RecordType::TXT)),
        ResponseCode::NoError,
        &["www.miek.nl.\t1800\tIN\tTXT\t\"response\""],
        &[],
        &[],
    )
}

fn soa_denial(q: &str, t: RecordType) -> Message {
    msg(
        Some((q, t)),
        ResponseCode::NXDomain,
        &[],
        &["miek.nl.\t1800\tIN\tSOA\tlinode.atoom.net. miek.miek.nl. 1461471181 14400 3600 604800 14400"],
        &[],
    )
}

#[test]
fn zone_signing_black_lies() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = test_nxdomain_msg();
    sign(&d, &mut m, "miek.nl.");
    assert!(section(&m.authorities, 2), "Authority section should have 2 sigs");
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    let nsec_rr = m
        .authorities
        .iter()
        .find(|r| r.record_type() == RecordType::NSEC)
        .expect("Expected NSEC, got none");
    assert_eq!(nsec_rr.name, n("ww.miek.nl."));
    let x = nsec_of(&m.authorities).unwrap();
    assert_eq!(x.next_domain_name().to_ascii(), "\\000.ww.miek.nl.");
    assert_eq!(verify_all(&m, &[new_key()]), 2);
}

#[test]
fn black_lies_no_error() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = test_success_msg();
    sign(&d, &mut m, "miek.nl.");
    assert_eq!(m.metadata.response_code, ResponseCode::NoError);
    assert_eq!(m.answers.len(), 2, "Answer section should have 2 RRs");
    assert!(m.answers.iter().any(|r| r.record_type() == RecordType::RRSIG));
    assert!(m.answers.iter().any(|r| r.record_type() == RecordType::TXT));
    assert_eq!(verify_all(&m, &[new_key()]), 1);
}

#[test]
fn black_lies_apex_nsec() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = soa_denial("miek.nl.", RecordType::NSEC);
    sign(&d, &mut m, "miek.nl.");
    assert!(m.authorities.is_empty(), "Authority section should be empty");
    assert_eq!(m.answers.len(), 2, "Answer section should have 2 RRs");
    assert!(m.answers.iter().any(|r| r.record_type() == RecordType::RRSIG));
    let x = nsec_of(&m.answers).expect("Expected NSEC in answer section");
    let b = bitmap(x);
    for t in [RecordType::SOA, RecordType::NSEC, RecordType::RRSIG] {
        assert!(b.contains(&t), "NSEC must have SOA, RRSIG and NSEC in its bitmap");
    }
    assert_eq!(verify_all(&m, &[new_key()]), 1);
}

#[test]
fn black_lies_nsec() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = soa_denial("www.miek.nl.", RecordType::NSEC);
    sign(&d, &mut m, "miek.nl.");
    assert!(m.authorities.is_empty(), "Authority section should be empty");
    assert_eq!(m.answers.len(), 2, "Answer section should have 2 RRs");
    let x = nsec_of(&m.answers).expect("Expected NSEC in answer section");
    let b = bitmap(x);
    assert!(b.contains(&RecordType::NSEC) && b.contains(&RecordType::RRSIG));
}

#[test]
fn black_lies_apex_ds() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = soa_denial("miek.nl.", RecordType::DS);
    sign(&d, &mut m, "miek.nl.");
    assert!(section(&m.authorities, 2), "Authority section should have 2 sigs");
    let x = nsec_of(&m.authorities).expect("Expected NSEC, got none");
    assert!(
        !correct_nsec_for_ds(x),
        "NSEC DS at the apex zone should cover all apex type."
    );
}

#[test]
fn black_lies_ds() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = soa_denial("sub.miek.nl.", RecordType::DS);
    sign(&d, &mut m, "miek.nl.");
    assert!(section(&m.authorities, 2), "Authority section should have 2 sigs");
    let x = nsec_of(&m.authorities).expect("Expected NSEC, got none");
    assert!(correct_nsec_for_ds(x), "NSEC DS should cover delegation type only.");
}

// black_lies_bitmap_test.go

fn test_tlsa_msg() -> Message {
    msg(
        Some(("25._tcp.example.org.", RecordType::TLSA)),
        ResponseCode::NoError,
        &[],
        &["example.org.\t1800\tIN\tSOA\tlinode.example.org. miek.example.org. 1461471181 14400 3600 604800 14400"],
        &[],
    )
}

#[test]
fn black_lies_bitmap_no_data() {
    let d = new_dnssec(&["example.org."]);
    let mut m = test_tlsa_msg();
    sign(&d, &mut m, "example.org.");
    let x = nsec_of(&m.authorities).unwrap();
    assert!(!bitmap(x).contains(&RecordType::TLSA), "{:?}", bitmap(x));
}

#[test]
fn black_lies_bitmap_name_error() {
    let d = new_dnssec(&["example.org."]);
    let mut m = test_tlsa_msg();
    m.metadata.response_code = ResponseCode::NXDomain;
    sign(&d, &mut m, "example.org.");
    let x = nsec_of(&m.authorities).unwrap();
    assert!(!bitmap(x).contains(&RecordType::TLSA), "{:?}", bitmap(x));
}

// cache_test.go

fn test_msg() -> Message {
    msg(
        None,
        ResponseCode::NoError,
        &["miek.nl.\t1703\tIN\tMX\t1 aspmx.l.google.com."],
        &["miek.nl.\t1703\tIN\tNS\tomval.tednet.nl."],
        &[],
    )
}

#[test]
fn cache_set() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = test_msg();
    let k = hash(&m.answers); // before we add the sig
    sign(&d, &mut m, "miek.nl.");
    assert!(d.get(k, SERVER).is_some(), "Signature was not added to the cache");
}

#[test]
fn cache_not_valid_expired() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = test_msg();
    let k = hash(&m.answers);
    sign_at(
        &d,
        &mut m,
        "miek.nl.",
        SystemTime::now() - Duration::from_secs(9 * 86400),
    );
    assert!(
        d.get(k, SERVER).is_none(),
        "Signature was added to the cache even though not valid"
    );
}

#[test]
fn cache_empty_sigs_not_cached() {
    let d = new_dnssec_keys(&["miek.nl."], vec![]);
    let mut m = test_msg();
    let k = hash(&m.answers);
    sign(&d, &mut m, "miek.nl.");
    assert!(d.get(k, SERVER).is_none(), "Empty signatures should not be cached");
}

#[test]
fn cache_not_valid_yet() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = test_msg();
    let k = hash(&m.answers);
    sign_at(
        &d,
        &mut m,
        "miek.nl.",
        SystemTime::now() + Duration::from_secs(9 * 86400),
    );
    assert!(
        d.get(k, SERVER).is_none(),
        "Signature was added to the cache even though not valid yet"
    );
}

#[test]
fn cache_hit_reuses_signature_and_clean_drops_old() {
    let d = new_dnssec(&["miek.nl."]);
    let mut a = test_msg();
    sign(&d, &mut a, "miek.nl.");
    let mut b = test_msg();
    sign(&d, &mut b, "miek.nl.");
    assert_eq!(
        a.answers, b.answers,
        "a cache hit returns the same (randomized ECDSA) signature"
    );
    // a changed TTL is a different RRset
    let mut c = test_msg();
    c.answers[0].ttl = 1702;
    let k = hash(&c.answers);
    assert!(d.get(k, SERVER).is_none());

    let before = d.cache.len();
    assert!(before > 0);
    clean(&d.cache);
    assert_eq!(d.cache.len(), before, "fresh signatures stay");
    let mut old = test_msg();
    old.answers[0].ttl = 1;
    old.authorities[0].ttl = 1;
    sign_at(
        &d,
        &mut old,
        "miek.nl.",
        SystemTime::now() - Duration::from_secs(7 * 86400),
    );
    assert_eq!(d.cache.len(), before + 2);
    clean(&d.cache);
    assert_eq!(d.cache.len(), before, "signatures near expiry are dropped");
}

// dnssec_test.go

#[test]
fn zone_signing() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = test_msg();
    sign(&d, &mut m, "miek.nl.");
    assert!(section(&m.answers, 1), "Answer section should have 1 RRSIG");
    assert!(section(&m.authorities, 1), "Authority section should have 1 RRSIG");
    assert_eq!(verify_all(&m, &[new_key()]), 2);
}

#[test]
fn zone_signing_double() {
    let mut d = new_dnssec(&["miek.nl."]);
    let key1 = key_from(PUB_KEY1, PRIV_KEY1);
    let mut keys = (*d.keys).clone();
    keys.push(key1.clone());
    d.keys = Arc::new(keys);
    let mut m = test_msg();
    sign(&d, &mut m, "miek.nl.");
    assert!(section(&m.answers, 2), "Answer section should have 2 RRSIGs");
    assert!(section(&m.authorities, 2), "Authority section should have 2 RRSIGs");
    assert_eq!(verify_all(&m, &[new_key(), key1]), 4);
}

/// A key for miek.nl can be used for example.org.
#[test]
fn signing_different_zone() {
    let d = new_dnssec(&["example.org."]);
    let mut m = msg(
        None,
        ResponseCode::NoError,
        &["example.org.\t1703\tIN\tMX\t1 aspmx.l.google.com."],
        &["example.org.\t1703\tIN\tNS\tomval.tednet.nl."],
        &[],
    );
    sign(&d, &mut m, "example.org.");
    assert!(section(&m.answers, 1), "Answer section should have 1 RRSIG");
    assert!(section(&m.authorities, 1), "Authority section should have 1 RRSIG");
}

#[test]
fn signing_cname() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = msg(
        None,
        ResponseCode::NoError,
        &["www.miek.nl.\t1800\tIN\tCNAME\ta.miek.nl."],
        &[],
        &[],
    );
    sign(&d, &mut m, "miek.nl.");
    assert!(section(&m.answers, 1), "Answer section should have 1 RRSIG");
}

#[test]
fn signing_dname() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = msg(
        None,
        ResponseCode::NoError,
        &[
            "a.dname.miek.nl.\t1800\tIN\tCNAME\ta.test.miek.nl.",
            "a.test.miek.nl.\t1800\tIN\tA\t139.162.196.78",
            "dname.miek.nl.\t1800\tIN\tDNAME\ttest.miek.nl.",
        ],
        &[],
        &[],
    );
    // We sign *everything* we see, also the synthesized CNAME.
    sign(&d, &mut m, "miek.nl.");
    assert!(section(&m.answers, 3), "Answer section should have 3 RRSIGs");
    assert_eq!(verify_all(&m, &[new_key()]), 3);
}

#[test]
fn signing_empty() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = msg(
        Some(("a.miek.nl.", RecordType::A)),
        ResponseCode::NoError,
        &[],
        &["miek.nl.\t1800\tIN\tSOA\tns.miek.nl. dnsmaster.miek.nl. 2017100301 200 100 604800 3600"],
        &[],
    );
    sign(&d, &mut m, "miek.nl.");
    assert!(section(&m.authorities, 2), "Authority section should have 2 RRSIGs");
}

fn delegation(signed: bool) -> Message {
    let ds = format!("sub.{DS_KEY}");
    let mut ns = vec!["sub.miek.nl.\t1800\tIN\tNS\tns1.sub.miek.nl."];
    if signed {
        ns.push(&ds);
    }
    msg(
        Some(("sub.miek.nl.", RecordType::NS)),
        ResponseCode::NoError,
        &[],
        &ns,
        &["ns1.sub.miek.nl.\t1800\tIN\tA\t192.0.2.1"],
    )
}

#[test]
fn delegation_signed() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = delegation(true);
    sign(&d, &mut m, "miek.nl.");
    assert!(section(&m.authorities, 1), "Authority section should have 1 RRSIGs");
    assert!(section(&m.additionals, 0), "Extra section should not have RRSIGs");
    assert_eq!(verify_all(&m, &[new_key()]), 1);
}

#[test]
fn delegation_unsigned() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = delegation(false);
    sign(&d, &mut m, "miek.nl.");
    assert!(section(&m.authorities, 1), "Authority section should have 1 RRSIG");
    assert!(section(&m.additionals, 0), "Extra section should not have RRSIG");
    let x = nsec_of(&m.authorities).expect("Authority section should hold a NSEC record");
    let sig = m
        .authorities
        .iter()
        .find_map(rrsig_of)
        .expect("Authority section should hold a RRSIG record");
    assert_eq!(sig.input().type_covered, RecordType::NSEC);
    assert!(correct_nsec_for_ds(x), "NSEC as invalid TypeBitMap for a DS");
    assert_eq!(x.next_domain_name().to_ascii(), "sub\\000.miek.nl.");
    assert_eq!(verify_all(&m, &[new_key()]), 1);
}

/// When signing fails mid-way through several keys, `sign` returns an
/// error and no partial signatures.
#[test]
fn sign_returns_nil_on_error() {
    let k1 = new_key();
    let broken = k1.broken();
    let d = new_dnssec_keys(&["miek.nl."], vec![k1, broken]);
    let m = test_msg();
    let (incep, expir) = incep_expir(SystemTime::now());
    let r = d.sign(&m.answers, &n("miek.nl."), 1703, incep, expir, SERVER);
    assert!(r.is_err(), "Expected error from broken key");
}

// cname_signing_test.go

/// A CNAME whose target is outside our zones: only the CNAME is signed.
#[test]
fn signing_cname_out_of_zone() {
    let d = new_dnssec(&["miek.nl."]);
    let mut m = msg(
        None,
        ResponseCode::NoError,
        &[
            "www.miek.nl.\t1800\tIN\tCNAME\ttarget.example.com.",
            "target.example.com.\t1800\tIN\tA\t127.0.0.1",
        ],
        &[],
        &[],
    );
    sign(&d, &mut m, "miek.nl.");
    let sigs: Vec<&RRSIG> = m.answers.iter().filter_map(rrsig_of).collect();
    assert_eq!(sigs.len(), 1, "exactly 1 RRSIG (the in-zone CNAME)");
    assert_eq!(sigs[0].input().type_covered, RecordType::CNAME);
    assert_eq!(sigs[0].input().signer_name, n("miek.nl."));
}

/// A CNAME target in another of our zones: both signed, each by its zone.
#[test]
fn signing_cname_cross_zone() {
    let d = new_dnssec(&["miek.nl.", "example.org."]);
    let mut m = msg(
        None,
        ResponseCode::NoError,
        &[
            "www.miek.nl.\t1800\tIN\tCNAME\tdb.example.org.",
            "db.example.org.\t1800\tIN\tA\t127.0.0.1",
        ],
        &[],
        &[],
    );
    sign(&d, &mut m, "miek.nl.");
    let sigs: Vec<&RRSIG> = m.answers.iter().filter_map(rrsig_of).collect();
    assert_eq!(sigs.len(), 2, "CNAME + cross-zone A");
    for s in sigs {
        match s.input().type_covered {
            RecordType::CNAME => assert_eq!(s.input().signer_name, n("miek.nl.")),
            RecordType::A => assert_eq!(s.input().signer_name, n("example.org.")),
            t => panic!("unexpected RRSIG covering {t}"),
        }
    }
}

// More algorithms and split keys.

#[test]
fn every_algorithm_verifies() {
    for (public, private) in [
        (P384_PUB, P384_PRIV),
        (ED25519_PUB, ED25519_PRIV),
        (RSASHA512_PUB, RSASHA512_PRIV),
        (RSASHA256_1024_PUB, RSASHA256_1024_PRIV),
        (RSASHA512_1024_PUB, RSASHA512_1024_PRIV),
        (PUB_KEY1, PRIV_KEY1),
    ] {
        let k = key_from(public, private);
        let d = new_dnssec_keys(&["example.org."], vec![k.clone()]);
        let mut m = msg(
            Some(("a.example.org.", RecordType::A)),
            ResponseCode::NoError,
            &[
                "a.example.org.\t300\tIN\tA\t192.0.2.1",
                "a.example.org.\t300\tIN\tA\t192.0.2.2",
            ],
            &[],
            &[],
        );
        sign(&d, &mut m, "example.org.");
        assert_eq!(verify_all(&m, std::slice::from_ref(&k)), 1, "{public}");
        let mut m = msg(
            Some(("nx.example.org.", RecordType::A)),
            ResponseCode::NXDomain,
            &[],
            &["example.org.\t1800\tIN\tSOA\tns.example.org. h.example.org. 1 2 3 4 5"],
            &[],
        );
        sign(&d, &mut m, "example.org.");
        assert_eq!(verify_all(&m, &[k]), 2, "{public}");
    }
    let k = key_from(CLUSTER_PUB, CLUSTER_PRIV);
    let d = new_dnssec_keys(&["cluster.local."], vec![k.clone()]);
    let mut m = msg(
        None,
        ResponseCode::NoError,
        &["svc.cluster.local.\t5\tIN\tA\t10.0.0.1"],
        &[],
        &[],
    );
    sign(&d, &mut m, "cluster.local.");
    assert_eq!(verify_all(&m, &[k]), 1);
}

// RSA keys ring refuses, made with `go run ./go/signref gen ALG 1024
// example.org` (test keys only).
const RSASHA256_1024_PUB: &str = "example.org.\t3600\tIN\tDNSKEY\t256 3 8 AwEAAbezbrDk4PYsZJjO0qGvuJ1u3z2hLjYjQ27TTm2Wrw+rg+efzHNCslajonxYxyB/Jc57OSWOEm6oAPnhyNv59SNsI15f8Q0xfO7VY4HB604SfbHGxGhiG54CrachIHmDrvJgtrx8bDFRyOG1+QEWniEkKxZoNZc8xF3HAc6GIcmZ";
const RSASHA256_1024_PRIV: &str = "Private-key-format: v1.3
Algorithm: 8 (RSASHA256)
Modulus: t7NusOTg9ixkmM7Soa+4nW7fPaEuNiNDbtNObZavD6uD55/Mc0KyVqOifFjHIH8lzns5JY4SbqgA+eHI2/n1I2wjXl/xDTF87tVjgcHrThJ9scbEaGIbngKtpyEgeYOu8mC2vHxsMVHI4bX5ARaeISQrFmg1lzzEXccBzoYhyZk=
PublicExponent: AQAB
PrivateExponent: P/Alnk9Dl5tS9jbCbEFnnfA5pk9D8NbsQRYuDYmta+RUOFnPxOxZeztgMiyKPl7S71/HP7GH69jw4gh6q0oATpjN5j2dUQS3bZkmEjMe5kQqHRdUHq+naXWICjMRlp44zozQvHKo1tydcQYpfP9FP8Fa9qmI3eRotNsEob7p2iM=
Prime1: xRR5ci0IDP8FiOlFjq13W3Faw2y9NIn5+IV2fxPCJ8DdT2ImBSxesGFsREN+0yDcFrfm+0NN473F6Jln7gEwlw==
Prime2: 7p79fWx/LhUY3EwMi6pqfHubQpqEiNOrYU2GplP2dkVgZ9mkvhXFM+psQF99N03aSbQH7qTBANRYaAdexXjtTw==
Exponent1: SB+mElLIj3kE3YYBHqX8+EoTnVE+LOwRvxGYvAjPFR1P4K1anKoQPRxqMtFAqKNt6CKFNY78AkyBEQ6TKlblIQ==
Exponent2: SNlxOmFtUnxOYrM1AU69w9NYyzSxUbSNld89RHpNvD3h+NKRYRb0Za0j72M3rzKteeLkqQ7TfZVWiCv32wHYMQ==
Coefficient: KPY1TMdEGNcpLJ0dBJQqwvMwH/Oq+gQJETajGLpJIYIWl4Q1hicgeTcZ+G6kBPUbXrL4gPLBLGkdBwd5PfVI+g==
";
const RSASHA512_1024_PUB: &str = "example.org.\t3600\tIN\tDNSKEY\t256 3 10 AwEAAdVj2/6BJdu9jzSiC2EaYk2EmlvodZCxwxLRpjvojG9nO1u3FNnS+fhl0Ew8C7vx9y61ItUMIMfLIgTh0dZt5mutYpltXlJINdaOB5/RWyM9xJH3Rh5/6Sp4w2zBU1XBHA+VB8ZfCcCUdPaBl8wZsB/gfPs613AOfOvn4NNl9v65";
const RSASHA512_1024_PRIV: &str = "Private-key-format: v1.3
Algorithm: 10 (RSASHA512)
Modulus: 1WPb/oEl272PNKILYRpiTYSaW+h1kLHDEtGmO+iMb2c7W7cU2dL5+GXQTDwLu/H3LrUi1Qwgx8siBOHR1m3ma61imW1eUkg11o4Hn9FbIz3EkfdGHn/pKnjDbMFTVcEcD5UHxl8JwJR09oGXzBmwH+B8+zrXcA586+fg02X2/rk=
PublicExponent: AQAB
PrivateExponent: ODIbHnQOb0cFbpv6GTFkj/uK1wdp5pgZwlv5xi8gxLnP9QBK+m5ILDVL3Le3c2Bucxt6t9aAz3zcUaLSqwC4PEmefXq2Zq8T/tFBzBSMkWBDwa6DQ8xHcRb0UIj4Kj19XWbTKNbTSsV/Z0iBKFmoNd0bl0t2zXAo2vrF0YQItH0=
Prime1: /flLPMZMqJj3sfsnLGhl+lg3bYf0MmoJH5ZntT3NQrAVD/t/gxvhJYW1WNOda8/SREPXV+VX8mK6609W/mi4Hw==
Prime2: 1xetyNM2xbzpOVaSNgTDJ4zl0H8MAYi4vcQk7wBZSTjlWbaA4qlOeaBgcW0G10f6HIkNtelnUVVA7/psjObOJw==
Exponent1: EKrkqidlbocjclXGO17amnRhptmOSCS3VpBbXASjTOYba8IYmzUgMIM25I52vVWVOg+tuUH+5JRgKgM59VZQBw==
Exponent2: t7kfFPnswAwzvmlG7GM2+tJr/qJ2c9z/yAABeDB5E4VIyk+MWY86W8N0fY4eGMb/SV572pVqTdufYxwpmlUPYw==
Coefficient: RsbvivlhoTgoaKgXIkAipfdZ3F/ajSpcxD+vLuSg1aF6WTN2vtgigRy6jysibSIeX3rSC5n9WqbnH6jHnCRaWQ==
";

/// RSA signatures are deterministic (PKCS#1 v1.5), so they must be the bytes
/// Go's crypto/rsa makes: the expected RRSIGs are from `go run ./go/signref
/// sign KEY PRIVATE 1700000000 1800000000 < RRSET` (miekg/dns, as CoreDNS).
#[test]
fn rsa_signatures_match_go() {
    let cluster = ["svc.cluster.local.\t5\tIN\tA\t10.0.0.1"];
    let example = [
        "www.example.org.\t3600\tIN\tA\t192.0.2.1",
        "www.example.org.\t3600\tIN\tA\t192.0.2.2",
    ];
    let rsasha1_nsec3_pub = RSASHA1_PUB.replace(" 256 3 5 ", " 256 3 7 ");
    let rsasha1_nsec3_priv = RSASHA1_PRIV.replace("Algorithm: 5 (RSASHA1)", "Algorithm: 7 (RSASHA1NSEC3SHA1)");
    let tests: [(&str, &str, &[&str], &str); 5] = [
        (
            RSASHA1_PUB,
            RSASHA1_PRIV,
            &cluster,
            "svc.cluster.local.\t5\tIN\tRRSIG\tA 5 3 5 20270115080000 20231114221320 45330 cluster.local. K8lAq+hMsBLtVzKJLGTssQ9c3OYowCcoydbETgXvhECJvVEq8U4tO4Lr9ItX41ibRLNnQz4j06xTiXtFRm1Fd7nreQKPhrYzJiHTi9fS0e2BmG3dPsVcyTo1sRCZCKp0zO4h9mZtCP6HRek3iBUYyRKxolLmi/d6XI09LZuc3k8=",
        ),
        (
            &rsasha1_nsec3_pub,
            &rsasha1_nsec3_priv,
            &cluster,
            "svc.cluster.local.\t5\tIN\tRRSIG\tA 7 3 5 20270115080000 20231114221320 45332 cluster.local. UFQxYZlkl5XSv1LPaMe7rvLTx21ip2meRoyzhjsU921MD0xvSbsMlzWNShdnEPhywk0xEH2uErD32TYdvgyLMrqJEt6N90lDpkLL3BPnVnHFNKeO63rp29CKibkvL16BxAd/pRU6zX/Wa/8RCQwy24iPrbQyf7w2+YlvmGiFO6o=",
        ),
        (
            RSASHA256_1024_PUB,
            RSASHA256_1024_PRIV,
            &example,
            "www.example.org.\t3600\tIN\tRRSIG\tA 8 3 3600 20270115080000 20231114221320 38545 example.org. g8hciqfuZAjHy7aNSQd1NUWLbmXRLWeWRWBDdYywb9IqVx4Gf2ji6+U22mV+VRDm4noFOIk5ET9WCX+HuGJKCpyf1xYymbXK+zIMgaRTcQ+9QnzTAhpEETvlaqjAFprT7b/kISVXylKF7T2CQ6vbQ4FegWhoh2h1ljupaLMRnQY=",
        ),
        (
            RSASHA512_1024_PUB,
            RSASHA512_1024_PRIV,
            &example,
            "www.example.org.\t3600\tIN\tRRSIG\tA 10 3 3600 20270115080000 20231114221320 39261 example.org. V0tQnWDOH73YX96svJSHqnE7QZecSQ/VvkTlDkI5zeuHZCyMLlmyRsVg5/6fFsibUHNN/v3cXV5XEZzgubkCIS9mqLL6PRWRoew1BDvuaQYu7cUT9xRjOch0NxFzNQZ8B3PXHXFllWy1tEptWq7awlzJGWUGEzU4H3womUNHEqs=",
        ),
        // 2048 bits: ring
        (
            CLUSTER_PUB,
            CLUSTER_PRIV,
            &cluster,
            "svc.cluster.local.\t5\tIN\tRRSIG\tA 8 3 5 20270115080000 20231114221320 65355 cluster.local. gGgS1cs/ao4SYkG16nXyKqSz6br3Au4TWovdTXdA3HiuAhfYlgK7sZEEE+MVGE83xtzfejRPQXr87N97y39rx2edGVVpI4QZ//EQft0H7+7xP1fGOS9+8U5kwcvKqSMOssSAw8aaGFT0gSi2R/+COQTx57wa1TjPyCaQEXXmv9LlBRGXXCG2J1jla1tHMwbTT2Zbu2VpRrSYFhHyrBYWVFUD2HQtcexvMleiqA2kbcsKOT02t5GvhPC+qT4KBvFnxWhPwrLJ1M1oTyXKD0INZ4bcVIfDKoxJiRphThi7bnCX3zbHKSIbbQvOOV/mC3BP0ahXkP0pnn0aYXMrtmmH1Q==",
        ),
    ];
    for (public, private, rrset, want) in tests {
        let k = key_from(public, private);
        let rrs: Vec<Record> = rrset.iter().map(|s| rr(s)).collect();
        let signer = k.record.name.clone();
        let ttl = rrs[0].ttl;
        let sig = k.sign(&rrs, &signer, ttl, ttl, 1_700_000_000, 1_800_000_000).unwrap();
        let want = rr(want);
        assert_eq!(rrsig_of(&sig), rrsig_of(&want), "{public}");
        assert_eq!(sig.to_string(), want.to_string(), "{public}");
    }
}

#[test]
fn rsa_keys_under_1024_bits_are_rejected() {
    // GODEBUG=rsa1024min=0 go run ./go/signref gen 8 512 example.org; Go
    // reads it but refuses to sign with it.
    let record = rr(
        "example.org.\t3600\tIN\tDNSKEY\t256 3 8 AwEAAcrTUc6ClFAMOt6rEFVZVzvwYG8Eez+Bs+remtg7/0vwcd55s1EKZF0tGRYvmhoPpkJBTBC3bqQ8IUzqhIxFcBk=",
    );
    let private = "Private-key-format: v1.3
Algorithm: 8 (RSASHA256)
Modulus: ytNRzoKUUAw63qsQVVlXO/BgbwR7P4Gz6t6a2Dv/S/Bx3nmzUQpkXS0ZFi+aGg+mQkFMELdupDwhTOqEjEVwGQ==
PublicExponent: AQAB
PrivateExponent: E1vPvegCXjuJ7jvMlMuGAyS3x5DZb0p4ENhLVjfab6Bpdlx1vnH4D8ILrdQjs6IZjVZfjCQD6Uj238UinlKXaw==
Prime1: 5E07h+583BkIgPxBp56haM8z3T/yXufEWy/FCOpFAR8=
Prime2: 427TvlWSD6k/JOf1kKaPsIlQAsUVMVoBLU5xDQSXT8c=
Exponent1: lQJPw7YGKsXwBfgfhh8EbNsol9UABa+yOm4gZWQ6q7M=
Exponent2: m1rWGvra1gXXUz97t75/AqkZVXsImfiQO0GM6caMEXs=
Coefficient: gATsOYb0IIFVhcjEDJ3AicS5XgcPMgU2wHDoIrbreNM=
";
    let e = key::key_from_parts(record, private).unwrap_err();
    assert_eq!(
        e,
        "bad private key: crypto/rsa: 512-bit keys are insecure (see https://go.dev/pkg/crypto/rsa#hdr-Minimum_key_size)"
    );
}

#[test]
fn private_key_must_match() {
    let record = new_rr(PUB_KEY).unwrap().unwrap();
    assert!(key::key_from_parts(record.clone(), PRIV_KEY1).is_err());
    let e = key::key_from_parts(record, P384_PRIV).unwrap_err();
    assert_eq!(e, "bad private key");
}

#[tokio::test]
async fn split_keys_sign_dnskey_with_ksk_only() {
    let ksk = key_from(PUB_KEY1, PRIV_KEY1); // 257
    let zsk = key_from(P384_PUB, P384_PRIV); // 256
    let mut d = new_dnssec_keys(&["example.org."], vec![ksk.clone(), zsk.clone()]);
    d.splitkeys = true;
    let mut req = query("example.org.", RecordType::DNSKEY, true);
    req.msg.metadata.id = 7;
    let (rc, w) = serve(&d, &req).await;
    assert_eq!(rc.unwrap(), ResponseCode::NoError);
    let m = &w.msgs[0];
    let sigs: Vec<&RRSIG> = m.answers.iter().filter_map(rrsig_of).collect();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].input().key_tag, ksk.tag);
    assert_eq!(verify_all(m, &[ksk.clone(), zsk.clone()]), 1);

    let mut m = test_success_msg();
    m.queries[0] = Query::query(n("www.example.org."), RecordType::TXT);
    m.answers[0].name = n("www.example.org.");
    sign(&d, &mut m, "example.org.");
    let sigs: Vec<&RRSIG> = m.answers.iter().filter_map(rrsig_of).collect();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].input().key_tag, zsk.tag);
}

// setup_test.go

#[test]
fn setup_dnssec() {
    let dir = TempDir::new("dnssec-setup");
    dir.write("Kcluster.local.key", RSASHA1_PUB);
    dir.write("Kcluster.local.private", RSASHA1_PRIV);
    dir.write(
        "ksk_Kcluster.local.key",
        &RSASHA1_PUB.replace("DNSKEY 256", "DNSKEY 257"),
    );
    dir.write("ksk_Kcluster.local.private", RSASHA1_PRIV);

    struct Case {
        input: &'static str,
        should_err: bool,
        zones: &'static [&'static str],
        splitkeys: bool,
        capacity: usize,
        err: &'static str,
    }
    let ok = |input, zones, splitkeys, capacity| Case {
        input,
        should_err: false,
        zones,
        splitkeys,
        capacity,
        err: "",
    };
    let fail = |input, err| Case {
        input,
        should_err: true,
        zones: &[],
        splitkeys: false,
        capacity: DEFAULT_CAP,
        err,
    };
    #[allow(unused_mut)]
    let mut tests = vec![
        ok("dnssec", &[], false, DEFAULT_CAP),
        ok("dnssec example.org", &["example.org."], false, DEFAULT_CAP),
        ok("dnssec 10.0.0.0/8", &["10.in-addr.arpa."], false, DEFAULT_CAP),
        ok(
            "dnssec example.org {\n cache_capacity 100\n}",
            &["example.org."],
            false,
            100,
        ),
        ok(
            "dnssec cluster.local {\n key file Kcluster.local\n}",
            &["cluster.local."],
            false,
            DEFAULT_CAP,
        ),
        ok(
            "dnssec example.org cluster.local {\n key file Kcluster.local\n}",
            &["example.org.", "cluster.local."],
            false,
            DEFAULT_CAP,
        ),
        // fails
        fail("dnssec example.org {\n key file Kcluster.local\n}", "can not sign any"),
        fail("dnssec example.org {\n key\n}", "argument count"),
        fail("dnssec example.org {\n key file\n}", "argument count"),
        fail("dnssec\ndnssec", ""),
        ok(
            "dnssec cluster.local {\n key file Kcluster.local\n key file ksk_Kcluster.local\n}",
            &["cluster.local."],
            true,
            DEFAULT_CAP,
        ),
        // more errors
        fail(
            "dnssec cluster.local {\n key file Knothere\n}",
            "Knothere.key: no such file or directory",
        ),
        fail("dnssec cluster.local {\n cache_capacity x\n}", "invalid syntax"),
        fail("dnssec cluster.local {\n foo\n}", "unknown property 'foo'"),
        fail("dnssec cluster.local {\n key aws_secretsmanager\n}", "argument count"),
    ];
    // with the aws feature, the secret is fetched (see aws_secretsmanager_*)
    #[cfg(not(feature = "aws"))]
    tests.push(fail(
        "dnssec cluster.local {\n key aws_secretsmanager secret\n}",
        "not supported",
    ));
    for (i, tc) in tests.iter().enumerate() {
        let root = dir.0.clone();
        let res = with_controller("dnssec", tc.input, |c| {
            c.config.root = Some(root);
            dnssec_parse(c).map_err(|e| e.to_string())
        });
        match res {
            Err(e) => {
                assert!(tc.should_err, "Test {i}: unexpected error {e} for {}", tc.input);
                assert!(e.contains(tc.err), "Test {i}: error {e:?} should contain {:?}", tc.err);
            }
            Ok(cfg) => {
                assert!(!tc.should_err, "Test {i}: expected error for {}", tc.input);
                if !tc.zones.is_empty() {
                    assert_eq!(cfg.zones, tc.zones, "Test {i}");
                }
                assert_eq!(cfg.splitkeys, tc.splitkeys, "Test {i}");
                assert_eq!(cfg.capacity, tc.capacity, "Test {i}");
            }
        }
    }
}

// handler_test.go

const DB_MIEK_NL: &str = "
$TTL    30M
$ORIGIN miek.nl.
@       IN      SOA     linode.atoom.net. miek.miek.nl. (
                             1282630057 ; Serial
                             4H         ; Refresh
                             1H         ; Retry
                             7D         ; Expire
                             4H )       ; Negative Cache TTL
                IN      NS      linode.atoom.net.

                IN      MX      1  aspmx.l.google.com.

                IN      A       139.162.196.78
                IN      AAAA    2a01:7e00::f03c:91ff:fef1:6735

a               IN      A       139.162.196.78
                IN      AAAA    2a01:7e00::f03c:91ff:fef1:6735
www             IN      CNAME   a
deleg\t\t\tIN\t\tNS\t\tns01.deleg
\t\t\t\tIN\t\tDS\t\t18512 13 2 D4E806322598BC97A003EF1ACDFF352EEFF7B42DBB0D41B8224714C36AEF08D9
unsigned\t\tIN\t\tNS\t\tns01.deleg
";

fn query(name: &str, t: RecordType, do_bit: bool) -> Request {
    let mut req = crate::testutil::query(name, t, "10.240.0.1:40212");
    if do_bit {
        let mut e = Edns::new();
        e.set_max_payload(4096);
        e.set_dnssec_ok(true);
        req.msg.edns = Some(e);
    }
    req
}

async fn serve(h: &dyn Handler, req: &Request) -> (HandlerResult, CaptureWriter) {
    let mut w = CaptureWriter::new();
    let mut ctx = Context::new(".", SERVER);
    let rc = h.serve_dns(&mut ctx, &mut w, req).await;
    (rc, w)
}

/// A chain of `dnssec` and `file` set up from `body` (inside `.:53 { }`),
/// with relative paths under `root`.
fn chain(body: &str, root: &Path) -> Next {
    let blocks = parse_corefile(&format!(".:53 {{\n{body}\n}}"), "Corefile").expect("parses");
    let mut cfg = BlockConfig::new(ZoneAddr::parse(".:53", "53").unwrap());
    cfg.root = Some(root.to_path_buf());
    let mut hooks = Hooks::default();
    let factories: [(&'static str, &dyn PluginFactory); 2] = [("dnssec", &Setup), ("file", &crate::file::Setup)];
    for (name, f) in factories {
        let toks = blocks[0].tokens_for(name);
        if toks.is_empty() {
            continue;
        }
        let mut c = Controller::new(name, Dispenser::new(toks), &mut cfg, &mut hooks, ".".into());
        f.setup(&mut c).unwrap();
    }
    cfg.chain()
}

/// `test.Case` with `SortAndCheck`: compares sections after sorting, the
/// header name, TTL and type of each record, and for some types the data
/// (for RRSIG: type covered, labels and signer; for NSEC: next domain).
struct Case {
    qname: &'static str,
    qtype: RecordType,
    do_bit: bool,
    rcode: ResponseCode,
    answer: &'static [&'static str],
    ns: &'static [&'static str],
}

fn expected(rrs: &[&str]) -> Vec<Record> {
    rrs.iter()
        .map(|s| {
            // signatures in the Go tables are not checked (and some are
            // not valid base64)
            let s = if s.contains("RRSIG") {
                let mut t: Vec<&str> = s.split_whitespace().collect();
                t.pop();
                t.push("AAAA");
                t.join(" ")
            } else {
                s.to_string()
            };
            rr(&s)
        })
        .collect()
}

fn sort_key(r: &Record) -> (String, u16, u16) {
    let covered = rrsig_of(r).map(|s| u16::from(s.input().type_covered)).unwrap_or(0);
    (r.name.to_ascii().to_lowercase(), u16::from(r.record_type()), covered)
}

fn check_section(what: &str, got: &[Record], want: &[Record]) -> Result<(), String> {
    if got.len() != want.len() {
        return Err(format!(
            "{what} contained {} results, {} expected: {got:?}",
            got.len(),
            want.len()
        ));
    }
    let mut got = got.to_vec();
    let mut want = want.to_vec();
    got.sort_by_key(sort_key);
    want.sort_by_key(sort_key);
    for (i, (a, b)) in got.iter().zip(&want).enumerate() {
        if !a.name.eq_case(&b.name) || a.ttl != b.ttl || a.record_type() != b.record_type() {
            return Err(format!("{what} RR {i}: got {a}, want {b}"));
        }
        let same = match (&a.data, &b.data) {
            (RData::DNSSEC(DNSSECRData::RRSIG(x)), RData::DNSSEC(DNSSECRData::RRSIG(y))) => {
                x.input().type_covered == y.input().type_covered
                    && x.input().num_labels == y.input().num_labels
                    && x.input().signer_name.eq_case(&y.input().signer_name)
            }
            (RData::DNSSEC(DNSSECRData::NSEC(x)), RData::DNSSEC(DNSSECRData::NSEC(y))) => {
                x.next_domain_name().eq_case(y.next_domain_name())
            }
            (RData::DNSSEC(_), _) => true, // DNSKEY, DS: header only
            (x, y) => x == y,
        };
        if !same {
            return Err(format!("{what} RR {i}: got {a}, want {b}"));
        }
    }
    Ok(())
}

impl Case {
    async fn run(&self, h: &dyn Handler, keys: &[Key]) -> Message {
        let req = query(self.qname, self.qtype, self.do_bit);
        let (rc, w) = serve(h, &req).await;
        let Some(m) = w.msg().cloned() else {
            assert_eq!(result_rcode(&rc), self.rcode, "{} {}", self.qname, self.qtype);
            return Message::new(0, MessageType::Response, OpCode::Query);
        };
        assert_eq!(m.metadata.response_code, self.rcode, "{} {}", self.qname, self.qtype);
        check_section("answer", &m.answers, &expected(self.answer))
            .unwrap_or_else(|e| panic!("{} {}: {e}", self.qname, self.qtype));
        check_section("authority", &m.authorities, &expected(self.ns))
            .unwrap_or_else(|e| panic!("{} {}: {e}", self.qname, self.qtype));
        verify_all(&m, keys);
        m
    }
}

#[tokio::test]
async fn lookup_zone() {
    let dir = TempDir::new("dnssec-lookup");
    dir.write("db.miek.nl", DB_MIEK_NL);
    dir.write("Kmiek.nl.key", PUB_KEY);
    dir.write("Kmiek.nl.private", PRIV_KEY);
    let h = chain(
        "dnssec miek.nl {\n key file Kmiek.nl\n}\nfile db.miek.nl miek.nl",
        &dir.0,
    )
    .unwrap();
    let ok = ResponseCode::NoError;
    let cases = [
        Case {
            qname: "miek.nl.",
            qtype: RecordType::DNSKEY,
            do_bit: false,
            rcode: ok,
            answer: &[
                "miek.nl.\t3600\tIN\tDNSKEY\t257 3 13 0J8u0XJ9GNGFEBXuAmLu04taHG4BXPP3gwhetiOUMnGA+x09nqzgF5IYOyjWB7N3rXqQbnOSILhH1hnuyh7mmA==",
            ],
            ns: &[],
        },
        Case {
            qname: "miek.nl.",
            qtype: RecordType::NS,
            do_bit: true,
            rcode: ok,
            answer: &[
                "miek.nl.\t1800\tIN\tNS\tlinode.atoom.net.",
                "miek.nl.\t1800\tIN\tRRSIG\tNS 13 2 1800 20220101121212 20220201121212 18512 miek.nl. RandomNotChecked",
            ],
            ns: &[],
        },
        Case {
            qname: "deleg.miek.nl.",
            qtype: RecordType::NS,
            do_bit: true,
            rcode: ok,
            answer: &[],
            ns: &[
                "deleg.miek.nl.\t1800\tIN\tDS\t18512 13 2 D4E806322598BC97A003EF1ACDFF352EEFF7B42DBB0D41B8224714C36AEF08D9",
                "deleg.miek.nl.\t1800\tIN\tNS\tns01.deleg.miek.nl.",
                "deleg.miek.nl.\t1800\tIN\tRRSIG\tDS 13 3 1800 20220101121212 20220201121212 18512 miek.nl. RandomNotChecked",
            ],
        },
        Case {
            qname: "unsigned.miek.nl.",
            qtype: RecordType::NS,
            do_bit: true,
            rcode: ok,
            answer: &[],
            ns: &[
                "unsigned.miek.nl.\t1800\tIN\tNS\tns01.deleg.miek.nl.",
                "unsigned.miek.nl.\t1800\tIN\tNSEC\tunsigned\\000.miek.nl. NS RRSIG NSEC",
                "unsigned.miek.nl.\t1800\tIN\tRRSIG\tNSEC 13 3 1800 20220101121212 20220201121212 18512 miek.nl. RandomNotChecked",
            ],
        },
        // DS should not come from dnssec plugin
        Case {
            qname: "deleg.miek.nl.",
            qtype: RecordType::DS,
            do_bit: false,
            rcode: ok,
            answer: &[
                "deleg.miek.nl.\t1800\tIN\tDS\t18512 13 2 D4E806322598BC97A003EF1ACDFF352EEFF7B42DBB0D41B8224714C36AEF08D9",
            ],
            ns: &["miek.nl.\t1800\tIN\tNS\tlinode.atoom.net."],
        },
        Case {
            qname: "unsigned.miek.nl.",
            qtype: RecordType::DS,
            do_bit: false,
            rcode: ok,
            answer: &[],
            ns: &["miek.nl.\t1800\tIN\tSOA\tlinode.atoom.net. miek.miek.nl. 1282630057 14400 3600 604800 14400"],
        },
        Case {
            qname: "miek.nl.",
            qtype: RecordType::DS,
            do_bit: true,
            rcode: ok,
            answer: &[],
            ns: &[
                "miek.nl.\t1800\tIN\tNSEC\t\\000.miek.nl. A HINFO NS SOA MX TXT AAAA LOC SRV CERT SSHFP RRSIG NSEC DNSKEY TLSA HIP OPENPGPKEY SPF",
                "miek.nl.\t1800\tIN\tRRSIG\tNSEC 13 2 1800 20220101121212 20220201121212 18512 miek.nl. RandomNotChecked",
                "miek.nl.\t1800\tIN\tRRSIG\tSOA 13 2 3600 20171220141741 20171212111741 18512 miek.nl. 8bLTReqmuQtw==",
                "miek.nl.\t1800\tIN\tSOA\tlinode.atoom.net. miek.miek.nl. 1282630057 14400 3600 604800 14400",
            ],
        },
        Case {
            qname: "deleg.miek.nl.",
            qtype: RecordType::DS,
            do_bit: true,
            rcode: ok,
            answer: &[
                "deleg.miek.nl.\t1800\tIN\tDS\t18512 13 2 D4E806322598BC97A003EF1ACDFF352EEFF7B42DBB0D41B8224714C36AEF08D9",
                "deleg.miek.nl.\t1800\tIN\tRRSIG\tDS 13 3 1800 20220101121212 20220201121212 18512 miek.nl. RandomNotChecked",
            ],
            ns: &[
                "miek.nl.\t1800\tIN\tNS\tlinode.atoom.net.",
                "miek.nl.\t1800\tIN\tRRSIG\tNS 13 2 3600 20161217114912 20161209084912 18512 miek.nl. ad9gA8VWgF1H8ze9/0Rk2Q==",
            ],
        },
        Case {
            qname: "unsigned.miek.nl.",
            qtype: RecordType::DS,
            do_bit: true,
            rcode: ok,
            answer: &[],
            ns: &[
                "miek.nl.\t1800\tIN\tRRSIG\tSOA 13 2 3600 20171220141741 20171212111741 18512 miek.nl. 8bLTReqmuQtw==",
                "miek.nl.\t1800\tIN\tSOA\tlinode.atoom.net. miek.miek.nl. 1282630057 14400 3600 604800 14400",
                "unsigned.miek.nl.\t1800\tIN\tNSEC\t\\000.unsigned.miek.nl. NS RRSIG NSEC",
                "unsigned.miek.nl.\t1800\tIN\tRRSIG\tNSEC 13 3 1800 20220101121212 20220201121212 18512 miek.nl. RandomNotChecked",
            ],
        },
        Case {
            qname: "miek.nl.",
            qtype: RecordType::MX,
            do_bit: false,
            rcode: ok,
            answer: &["miek.nl.\t1800\tIN\tMX\t1 aspmx.l.google.com."],
            ns: &["miek.nl.\t1800\tIN\tNS\tlinode.atoom.net."],
        },
        Case {
            qname: "miek.nl.",
            qtype: RecordType::MX,
            do_bit: true,
            rcode: ok,
            answer: &[
                "miek.nl.\t1800\tIN\tMX\t1 aspmx.l.google.com.",
                "miek.nl.\t1800\tIN\tRRSIG\tMX 13 2 3600 20160503192428 20160425162428 18512 miek.nl. 4nxuGKitXjPVA9zP1JIUvA09",
            ],
            ns: &[
                "miek.nl.\t1800\tIN\tNS\tlinode.atoom.net.",
                "miek.nl.\t1800\tIN\tRRSIG\tNS 13 2 3600 20161217114912 20161209084912 18512 miek.nl. ad9gA8VWgF1H8ze9/0Rk2Q==",
            ],
        },
        Case {
            qname: "www.miek.nl.",
            qtype: RecordType::AAAA,
            do_bit: true,
            rcode: ok,
            answer: &[
                "a.miek.nl.\t1800\tIN\tAAAA\t2a01:7e00::f03c:91ff:fef1:6735",
                "a.miek.nl.\t1800\tIN\tRRSIG\tAAAA 13 3 3600 20160503193047 20160425163047 18512 miek.nl. UAyMG+gcnoXW3",
                "www.miek.nl.\t1800\tIN\tCNAME\ta.miek.nl.",
                "www.miek.nl.\t1800\tIN\tRRSIG\tCNAME 13 3 3600 20160503193047 20160425163047 18512 miek.nl. E3qGZn",
            ],
            ns: &[
                "miek.nl.\t1800\tIN\tNS\tlinode.atoom.net.",
                "miek.nl.\t1800\tIN\tRRSIG\tNS 13 2 3600 20161217114912 20161209084912 18512 miek.nl. ad9gA8VWgF1H8ze9/0Rk2Q==",
            ],
        },
        Case {
            qname: "wwwww.miek.nl.",
            qtype: RecordType::AAAA,
            do_bit: true,
            rcode: ok,
            answer: &[],
            ns: &[
                "miek.nl.\t1800\tIN\tRRSIG\tSOA 13 2 3600 20171220135446 20171212105446 18512 miek.nl. hCRzzjYz6w==",
                "miek.nl.\t1800\tIN\tSOA\tlinode.atoom.net. miek.miek.nl. 1282630057 14400 3600 604800 14400",
                "wwwww.miek.nl.\t1800\tIN\tNSEC\t\\000.wwwww.miek.nl. A HINFO TXT LOC SRV CERT SSHFP RRSIG NSEC TLSA HIP OPENPGPKEY SPF",
                "wwwww.miek.nl.\t1800\tIN\tRRSIG\tNSEC 13 3 3600 20171220135446 20171212105446 18512 miek.nl. cVUQWs8xw==",
            ],
        },
        Case {
            qname: "miek.nl.",
            qtype: RecordType::HINFO,
            do_bit: true,
            rcode: ok,
            answer: &[],
            ns: &[
                "miek.nl.\t1800\tIN\tNSEC\t\\000.miek.nl. A NS SOA MX TXT AAAA LOC SRV CERT SSHFP RRSIG NSEC DNSKEY TLSA HIP OPENPGPKEY SPF",
                "miek.nl.\t1800\tIN\tRRSIG\tNSEC 13 2 3600 20171220141741 20171212111741 18512 miek.nl. GuXROL7Uu+UiPcg==",
                "miek.nl.\t1800\tIN\tRRSIG\tSOA 13 2 3600 20171220141741 20171212111741 18512 miek.nl. 8bLTReqmuQtw==",
                "miek.nl.\t1800\tIN\tSOA\tlinode.atoom.net. miek.miek.nl. 1282630057 14400 3600 604800 14400",
            ],
        },
        // CoreDNS's test puts test.ErrorHandler (SERVFAIL) after file;
        // here file is last in the chain and refuses names outside its zones
        Case {
            qname: "www.example.org.",
            qtype: RecordType::AAAA,
            do_bit: true,
            rcode: ResponseCode::Refused,
            answer: &[],
            ns: &[],
        },
    ];
    let keys = [new_key()];
    for tc in &cases {
        tc.run(h.as_ref(), &keys).await;
    }
    // the NSEC bitmaps of denials leave out the query type
    for tc in &cases {
        let m = tc.run(h.as_ref(), &keys).await;
        if let Some(x) = nsec_of(&m.authorities)
            && tc.rcode == ok
            && m.answers.is_empty()
            && !m.authorities.iter().any(|r| r.record_type() == RecordType::DS)
            && tc.qtype != RecordType::NS
            && tc.qtype != RecordType::DS
        {
            assert!(!bitmap(x).contains(&tc.qtype), "{}: bitmap contains qtype", tc.qname);
        }
    }
}

#[tokio::test]
async fn lookup_dnskey() {
    let d = new_dnssec(&["miek.nl."]);
    let cases = [
        Case {
            qname: "miek.nl.",
            qtype: RecordType::DNSKEY,
            do_bit: false,
            rcode: ResponseCode::NoError,
            answer: &[
                "miek.nl.\t3600\tIN\tDNSKEY\t257 3 13 0J8u0XJ9GNGFEBXuAmLu04taHG4BXPP3gwhetiOUMnGA+x09nqzgF5IYOyjWB7N3rXqQbnOSILhH1hnuyh7mmA==",
            ],
            ns: &[],
        },
        Case {
            qname: "miek.nl.",
            qtype: RecordType::DNSKEY,
            do_bit: true,
            rcode: ResponseCode::NoError,
            answer: &[
                "miek.nl.\t3600\tIN\tDNSKEY\t257 3 13 0J8u0XJ9GNGFEBXuAmLu04taHG4BXPP3gwhetiOUMnGA+x09nqzgF5IYOyjWB7N3rXqQbnOSILhH1hnuyh7mmA==",
                "miek.nl.\t3600\tIN\tRRSIG\tDNSKEY 13 2 3600 20160503150844 20160425120844 18512 miek.nl. Iw/kNOyM",
            ],
            ns: &[],
        },
    ];
    for tc in &cases {
        let req = query(tc.qname, tc.qtype, tc.do_bit);
        let (_, w) = serve(&d, &req).await;
        assert!(w.msgs[0].metadata.authoritative, "Authoritative Answer should be true");
        tc.run(&d, &[new_key()]).await;
    }
}

#[tokio::test]
async fn no_do_bit_passes_through() {
    let d = Dnssec {
        next: crate::testutil::reply(|r| {
            let mut m = r.reply();
            m.answers.push(Record::from_rdata(
                r.qname().clone(),
                60,
                RData::A(kerndns_core::proto::rr::rdata::A::new(192, 0, 2, 1)),
            ));
            m
        }),
        ..new_dnssec(&["miek.nl."])
    };
    let (_, w) = serve(&d, &query("a.miek.nl.", RecordType::A, false)).await;
    assert_eq!(w.msgs[0].answers.len(), 1);
    let (_, w) = serve(&d, &query("a.miek.nl.", RecordType::A, true)).await;
    assert_eq!(w.msgs[0].answers.len(), 2);
    // outside the zones: untouched
    let (_, w) = serve(&d, &query("a.example.org.", RecordType::A, true)).await;
    assert_eq!(w.msgs[0].answers.len(), 1);
}

// key aws_secretsmanager, against a local Secrets Manager endpoint.

#[cfg(feature = "aws")]
mod aws_secretsmanager {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    use aws_config::Region;
    use aws_sdk_secretsmanager::config::Credentials;

    use super::*;

    /// A request the mock got: its headers (names lowercased) and body.
    struct Seen {
        headers: Vec<(String, String)>,
        body: String,
    }

    /// Answer every request with `status` and `body` (awsJson1_1), one per
    /// connection; return the address and the requests seen.
    fn mock(status: u16, body: String) -> (String, Arc<Mutex<Vec<Seen>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("http://{}", l.local_addr().unwrap());
        let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for conn in l.incoming() {
                let Ok(mut conn) = conn else { return };
                let mut r = BufReader::new(conn.try_clone().unwrap());
                let mut headers = Vec::new();
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                loop {
                    line.clear();
                    r.read_line(&mut line).unwrap();
                    let l = line.trim_end();
                    if l.is_empty() {
                        break;
                    }
                    let (k, v) = l.split_once(':').unwrap();
                    headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
                }
                let len: usize = headers
                    .iter()
                    .find(|(k, _)| k == "content-length")
                    .map_or(0, |(_, v)| v.parse().unwrap());
                let mut b = vec![0; len];
                r.read_exact(&mut b).unwrap();
                s2.lock().unwrap().push(Seen {
                    headers,
                    body: String::from_utf8(b).unwrap(),
                });
                let reason = if status == 200 { "OK" } else { "Bad Request" };
                let _ = write!(
                    conn,
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/x-amz-json-1.1\r\nx-amzn-RequestId: req-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (addr, seen)
    }

    fn loader(endpoint: &str) -> aws_config::ConfigLoader {
        super::aws::default_loader()
            .endpoint_url(endpoint)
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new("AKIDTEST", "secret", None, None, "test"))
    }

    fn secret_response(secret: &serde_json::Value) -> String {
        serde_json::json!({
            "ARN": "arn:aws:secretsmanager:us-east-1:123456789012:secret:dnssec-key-AbCdEf",
            "Name": "dnssec-key",
            "VersionId": "v1",
            "SecretString": secret.to_string(),
        })
        .to_string()
    }

    #[test]
    fn signs_with_the_key_from_the_secret() {
        let (addr, seen) = mock(
            200,
            secret_response(&serde_json::json!({"key": PUB_KEY1, "private": PRIV_KEY1})),
        );
        let k = super::aws::parse_key_with(loader(&addr), "dnssec-key").unwrap();
        let want = key_from(PUB_KEY1, PRIV_KEY1);
        assert_eq!(k.tag, want.tag);
        assert_eq!(k.record, want.record);

        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let h = |n: &str| seen[0].headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
        assert_eq!(h("x-amz-target"), Some("secretsmanager.GetSecretValue"));
        assert!(
            h("authorization").unwrap().contains("Credential=AKIDTEST/"),
            "{:?}",
            h("authorization")
        );
        let body: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
        assert_eq!(body["SecretId"], "dnssec-key");

        let d = new_dnssec_keys(&["example.org."], vec![k.clone()]);
        let mut m = msg(
            Some(("a.example.org.", RecordType::A)),
            ResponseCode::NoError,
            &["a.example.org.\t300\tIN\tA\t192.0.2.1"],
            &[],
            &[],
        );
        sign(&d, &mut m, "example.org.");
        assert_eq!(verify_all(&m, &[k]), 1);
    }

    #[test]
    fn service_error_is_worded_like_go() {
        let (addr, _) = mock(
            400,
            r#"{"__type":"ResourceNotFoundException","Message":"Secrets Manager can't find the specified secret."}"#
                .to_string(),
        );
        let e = super::aws::parse_key_with(loader(&addr), "nothere").unwrap_err();
        assert_eq!(
            e,
            "operation error Secrets Manager: GetSecretValue, https response error StatusCode: 400, RequestID: req-1, ResourceNotFoundException: Secrets Manager can't find the specified secret."
        );
    }

    #[test]
    fn secret_contents() {
        use super::aws::key_from_secret;
        let ok = |s: &serde_json::Value| key_from_secret(&s.to_string()).map(|k| k.tag);
        let want = key_from(PUB_KEY1, PRIV_KEY1).tag;
        // Go's encoding/json matches field names case-insensitively
        assert_eq!(
            ok(&serde_json::json!({"Key": PUB_KEY1, "PRIVATE": PRIV_KEY1})),
            Ok(want)
        );
        // RSASHA1, as in setup_test.go
        assert!(ok(&serde_json::json!({"key": RSASHA1_PUB, "private": RSASHA1_PRIV})).is_ok());
        for (secret, err) in [
            ("", "unexpected end of JSON input"),
            (
                "\"x\"",
                "json: cannot unmarshal string into Go value of type dnssec.SecretKeyData",
            ),
            (
                r#"{"key": 1}"#,
                "json: cannot unmarshal number into Go struct field SecretKeyData.key of type string",
            ),
            ("{}", "invalid public key format"),
            ("null", "invalid public key format"),
            (
                r#"{"key": "example.org. IN A 192.0.2.1", "private": ""}"#,
                "invalid public key format",
            ),
        ] {
            assert_eq!(key_from_secret(secret).map(|k| k.tag), Err(err.to_string()), "{secret}");
        }
        let e = key_from_secret(&serde_json::json!({"key": PUB_KEY1, "private": PRIV_KEY}).to_string()).unwrap_err();
        assert!(e.contains("bad private key"), "{e}");
    }
}
