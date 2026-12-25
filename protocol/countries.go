package protocol

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// CountryRanges is one country of DestinationPolicy.Countries.
type CountryRanges struct {
	// Code is two uppercase ASCII letters. Which letters name a country is the
	// sender's business: the ranges travel with the code, so the agent needs no
	// list of its own.
	Code string `json:"code"`
	// Ranges is the packed prefix list; see PackCountryRanges.
	Ranges string `json:"ranges"`
}

// The packed form is unpadded standard base64 of a 4-byte big-endian count of
// the IPv4 entries, then the entries, every IPv4 one before every IPv6 one. An
// entry is one byte of prefix length and ceil(length/8) address bytes. The IPv6
// entries are not counted: they are what follows.
//
// IT HAS ONE SPELLING PER SET OF ADDRESSES, because it is hashed as text with
// the rest of the policy: masked, sorted, disjoint, and merged (no two entries
// that together are one shorter prefix), with no bytes and no base64 bits left
// over. As in the CIDR lists, there are no IPv4-mapped IPv6 prefixes.
const (
	packedHeaderBytes = 4
	packedEntryBytes  = 1 + 16 // the longest entry, an IPv6 /128
)

// maxPackedLen is the longest string a valid table entry can be, checked before
// anything is decoded.
var maxPackedLen = base64.RawStdEncoding.EncodedLen(packedHeaderBytes + MaxPolicyCountryRanges*packedEntryBytes)

// PackCountryRanges writes prefixes in the packed form. They may come in any
// order, unmasked and overlapping; the result is the one spelling of the set of
// addresses they cover. An empty set, an invalid or IPv4-mapped prefix, and a
// set of more than MaxPolicyCountryRanges entries once merged are errors.
func PackCountryRanges(prefixes []netip.Prefix) (string, error) {
	if len(prefixes) == 0 {
		return "", fmt.Errorf("country ranges need at least one prefix")
	}
	sorted := make([]netip.Prefix, len(prefixes))
	for index, prefix := range prefixes {
		if !prefix.IsValid() {
			return "", fmt.Errorf("prefix %d is not valid", index)
		}
		if prefix.Addr().Is4In6() {
			return "", fmt.Errorf("%s is an IPv4-mapped IPv6 prefix; write the IPv4 prefix", prefix)
		}
		sorted[index] = prefix.Masked()
	}
	// By address (IPv4 sorts first), and a container before what it contains.
	slices.SortFunc(sorted, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	merged := sorted[:0]
	for _, prefix := range sorted {
		if n := len(merged); n > 0 && merged[n-1].Overlaps(prefix) {
			continue
		}
		merged = append(merged, prefix)
		// A merge can make the sibling of the entry before it.
		for n := len(merged); n > 1 && siblings(merged[n-2], merged[n-1]); n = len(merged) {
			merged[n-2] = netip.PrefixFrom(merged[n-2].Addr(), merged[n-2].Bits()-1)
			merged = merged[:n-1]
		}
	}
	if len(merged) > MaxPolicyCountryRanges {
		return "", fmt.Errorf("country has %d ranges, maximum is %d", len(merged), MaxPolicyCountryRanges)
	}
	v4 := 0
	raw := make([]byte, packedHeaderBytes, packedHeaderBytes+len(merged)*5)
	for _, prefix := range merged {
		if prefix.Addr().Is4() {
			v4++
		}
		address := prefix.Addr().AsSlice()
		raw = append(raw, byte(prefix.Bits()))
		raw = append(raw, address[:(prefix.Bits()+7)/8]...)
	}
	binary.BigEndian.PutUint32(raw, uint32(v4))
	return base64.RawStdEncoding.EncodeToString(raw), nil
}

// siblings is whether two different prefixes are the two halves of one.
func siblings(a, b netip.Prefix) bool {
	bits := a.Bits()
	return bits > 0 && bits == b.Bits() && a.Addr().BitLen() == b.Addr().BitLen() && a != b &&
		netip.PrefixFrom(a.Addr(), bits-1).Masked() == netip.PrefixFrom(b.Addr(), bits-1).Masked()
}

// UnpackCountryRanges reads the packed form, IPv4 first and sorted by address.
// It accepts only what PackCountryRanges writes.
func UnpackCountryRanges(packed string) ([]netip.Prefix, error) {
	raw, err := decodeCountryRanges(packed)
	if err != nil {
		return nil, err
	}
	// Counted first, so the slice is sized by entries that are there and not by
	// a count the sender wrote.
	count, err := walkCountryRanges(raw, nil)
	if err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, count)
	_, err = walkCountryRanges(raw, func(prefix netip.Prefix) { prefixes = append(prefixes, prefix) })
	return prefixes, err
}

func decodeCountryRanges(packed string) ([]byte, error) {
	if len(packed) > maxPackedLen {
		return nil, fmt.Errorf("country ranges are %d bytes, maximum is %d", len(packed), maxPackedLen)
	}
	// The base64 decoder skips line breaks, which would be a second spelling.
	if strings.ContainsAny(packed, "\r\n") {
		return nil, fmt.Errorf("country ranges hold a line break")
	}
	raw, err := base64.RawStdEncoding.Strict().DecodeString(packed)
	if err != nil {
		return nil, fmt.Errorf("country ranges are not unpadded base64: %w", err)
	}
	return raw, nil
}

// walkCountryRanges checks every rule of the packed form, calls yield (when not
// nil) with each prefix, and returns how many there are.
func walkCountryRanges(raw []byte, yield func(netip.Prefix)) (int, error) {
	if len(raw) < packedHeaderBytes {
		return 0, fmt.Errorf("country ranges are shorter than their header")
	}
	v4 := binary.BigEndian.Uint32(raw)
	rest := raw[packedHeaderBytes:]
	var previous netip.Prefix
	count := 0
	for ; len(rest) > 0 || uint32(count) < v4; count++ {
		width := 16
		if uint32(count) < v4 {
			width = 4
		}
		if len(rest) == 0 {
			return 0, fmt.Errorf("country ranges end before their %d IPv4 entries", v4)
		}
		if count == MaxPolicyCountryRanges {
			return 0, fmt.Errorf("country has more than %d ranges", MaxPolicyCountryRanges)
		}
		bits := int(rest[0])
		length := (bits + 7) / 8
		if bits > width*8 || len(rest) < 1+length {
			return 0, fmt.Errorf("country range %d is truncated or has a prefix length of %d", count, bits)
		}
		var address [16]byte
		copy(address[:], rest[1:1+length])
		rest = rest[1+length:]
		addr, _ := netip.AddrFromSlice(address[:width])
		prefix := netip.PrefixFrom(addr, bits)
		switch {
		case prefix.Masked() != prefix:
			return 0, fmt.Errorf("country range %s has bits set past its length", prefix)
		case addr.Is4In6():
			return 0, fmt.Errorf("country range %s is an IPv4-mapped IPv6 prefix", prefix)
		}
		// Sorted and disjoint leaves only neighbours able to be siblings. The
		// first IPv6 entry has no IPv6 neighbour before it.
		if previous.IsValid() && previous.Addr().BitLen() == addr.BitLen() {
			if !previous.Addr().Less(addr) || previous.Overlaps(prefix) || siblings(previous, prefix) {
				return 0, fmt.Errorf("country range %s follows %s: ranges must be sorted, disjoint and merged", prefix, previous)
			}
		}
		previous = prefix
		if yield != nil {
			yield(prefix)
		}
	}
	if count == 0 {
		return 0, fmt.Errorf("country ranges need at least one entry")
	}
	return count, nil
}

// validateCountries holds the table and the rules' codes to each other, and
// decodes each country once.
func validateCountries(policy *DestinationPolicy) error {
	used := make(map[string]bool, len(policy.Countries))
	ranges := 0
	for index, country := range policy.Countries {
		if !isCountryCode(country.Code) {
			return fmt.Errorf("countries[%d]: code %q is not two uppercase letters", index, country.Code)
		}
		if index > 0 && policy.Countries[index-1].Code >= country.Code {
			return fmt.Errorf("countries must be sorted by code without duplicates (%q before %q)", policy.Countries[index-1].Code, country.Code)
		}
		raw, err := decodeCountryRanges(country.Ranges)
		if err != nil {
			return fmt.Errorf("countries[%d] (%s): %w", index, country.Code, err)
		}
		count, err := walkCountryRanges(raw, nil)
		if err != nil {
			return fmt.Errorf("countries[%d] (%s): %w", index, country.Code, err)
		}
		if ranges += count; ranges > MaxPolicyCountryRanges {
			return fmt.Errorf("policy has more than %d country ranges", MaxPolicyCountryRanges)
		}
		used[country.Code] = false
	}
	for index, rule := range policy.Rules {
		for _, code := range rule.SourceCountries {
			if _, ok := used[code]; !ok {
				return fmt.Errorf("rules[%d] (%q): country %q is not in countries", index, rule.ID, code)
			}
			used[code] = true
		}
	}
	for _, country := range policy.Countries {
		if !used[country.Code] {
			return fmt.Errorf("country %q is used by no rule", country.Code)
		}
	}
	return nil
}

func isCountryCode(code string) bool {
	return len(code) == 2 && code[0] >= 'A' && code[0] <= 'Z' && code[1] >= 'A' && code[1] <= 'Z'
}
