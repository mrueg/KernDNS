// signref signs an RRset with miekg/dns, the signer CoreDNS's dnssec and
// sign plugins use, so KernDNS's RRSIGs can be compared byte for byte
// (crates/plugins/src/dnssec/tests.rs). RSA PKCS#1 v1.5 and Ed25519
// signatures are deterministic; ECDSA ones are not, so compare those by
// verifying instead.
//
//	go run . gen ALGORITHM BITS ZONE            # print a .key and a .private
//	go run . sign KEYFILE PRIVATEFILE INCEPTION EXPIRATION < RRSET
//
// sign reads the RRset in zone file format on stdin and prints the RRSIG,
// whose TTL and original TTL are the first record's TTL.
package main

import (
	"crypto"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "gen":
		err = gen(os.Args[2:])
	case "sign":
		err = sign(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: signref gen ALGORITHM BITS ZONE | sign KEYFILE PRIVATEFILE INCEPTION EXPIRATION < RRSET")
	os.Exit(2)
}

func gen(args []string) error {
	if len(args) != 3 {
		usage()
	}
	alg, err := strconv.Atoi(args[0])
	if err != nil {
		return err
	}
	bits, err := strconv.Atoi(args[1])
	if err != nil {
		return err
	}
	k := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: dns.Fqdn(args[2]), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     256,
		Protocol:  3,
		Algorithm: uint8(alg),
	}
	priv, err := k.Generate(bits)
	if err != nil {
		return err
	}
	fmt.Println(k.String())
	fmt.Print(k.PrivateKeyString(priv))
	return nil
}

func sign(args []string) error {
	if len(args) != 4 {
		usage()
	}
	pub, err := os.Open(args[0])
	if err != nil {
		return err
	}
	defer pub.Close()
	rr, err := dns.ReadRR(pub, args[0])
	if err != nil {
		return err
	}
	k, ok := rr.(*dns.DNSKEY)
	if !ok {
		return fmt.Errorf("%s: no DNSKEY", args[0])
	}
	priv, err := os.Open(args[1])
	if err != nil {
		return err
	}
	defer priv.Close()
	p, err := k.ReadPrivateKey(priv, args[1])
	if err != nil {
		return err
	}
	incep, err := strconv.ParseUint(args[2], 10, 32)
	if err != nil {
		return err
	}
	expir, err := strconv.ParseUint(args[3], 10, 32)
	if err != nil {
		return err
	}
	var rrs []dns.RR
	zp := dns.NewZoneParser(os.Stdin, "", "stdin")
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		rrs = append(rrs, rr)
	}
	if err := zp.Err(); err != nil {
		return err
	}
	if len(rrs) == 0 {
		return fmt.Errorf("no records on stdin")
	}
	h := rrs[0].Header()
	sig := &dns.RRSIG{
		Hdr:        dns.RR_Header{Name: h.Name, Rrtype: dns.TypeRRSIG, Class: h.Class, Ttl: h.Ttl},
		OrigTtl:    h.Ttl,
		Algorithm:  k.Algorithm,
		Labels:     uint8(dns.CountLabel(strings.TrimPrefix(h.Name, "*."))),
		Expiration: uint32(expir),
		Inception:  uint32(incep),
		KeyTag:     k.KeyTag(),
		SignerName: k.Hdr.Name,
	}
	if err := sig.Sign(p.(crypto.Signer), rrs); err != nil {
		return err
	}
	if err := sig.Verify(k, rrs); err != nil {
		return fmt.Errorf("own signature does not verify: %w", err)
	}
	fmt.Println(sig.String())
	return nil
}
