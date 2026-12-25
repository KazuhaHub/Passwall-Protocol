package protocol

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func prefixes(texts ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, text := range texts {
		out = append(out, netip.MustParsePrefix(text))
	}
	return out
}

func mustPack(t testing.TB, texts ...string) string {
	t.Helper()
	packed, err := PackCountryRanges(prefixes(texts...))
	if err != nil {
		t.Fatalf("pack %v: %v", texts, err)
	}
	return packed
}

// rawPacked builds the wire bytes by hand, so the decoder is held to the layout
// and not to whatever the encoder happens to write.
func rawPacked(v4count uint32, entries ...[]byte) string {
	raw := binary.BigEndian.AppendUint32(nil, v4count)
	for _, entry := range entries {
		raw = append(raw, entry...)
	}
	return base64.RawStdEncoding.EncodeToString(raw)
}

func TestPackCountryRangesLayout(t *testing.T) {
	got := mustPack(t, "2001:db8::/32", "10.0.0.0/8", "0.0.0.0/32")
	want := rawPacked(2, []byte{32, 0, 0, 0, 0}, []byte{8, 10}, []byte{32, 0x20, 0x01, 0x0d, 0xb8})
	if got != want {
		t.Fatalf("packed = %q, want %q", got, want)
	}
}

func TestPackCountryRangesCanonicalises(t *testing.T) {
	cases := map[string]struct{ in, want []string }{
		"unmasked":            {[]string{"10.1.2.3/8"}, []string{"10.0.0.0/8"}},
		"sorted, v4 first":    {[]string{"2001:db8::/32", "192.0.2.0/24", "10.0.0.0/8"}, []string{"10.0.0.0/8", "192.0.2.0/24", "2001:db8::/32"}},
		"duplicate":           {[]string{"10.0.0.0/8", "10.0.0.0/8"}, []string{"10.0.0.0/8"}},
		"contained":           {[]string{"10.1.0.0/16", "10.0.0.0/8", "10.255.0.0/16"}, []string{"10.0.0.0/8"}},
		"siblings":            {[]string{"10.0.1.0/24", "10.0.0.0/24"}, []string{"10.0.0.0/23"}},
		"cascade":             {[]string{"10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/25", "10.0.1.0/24"}, []string{"10.0.0.0/23"}},
		"adjacent, not one":   {[]string{"10.0.1.0/24", "10.0.2.0/24"}, []string{"10.0.1.0/24", "10.0.2.0/24"}},
		"everything":          {[]string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"}, []string{"0.0.0.0/0", "::/0"}},
		"v6 siblings":         {[]string{"2001:db8::/33", "2001:db8:8000::/33"}, []string{"2001:db8::/32"}},
		"covers mapped block": {[]string{"::fffe:0:0/96"}, []string{"::fffe:0:0/96"}},
	}
	for name, c := range cases {
		packed, err := PackCountryRanges(prefixes(c.in...))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got, err := UnpackCountryRanges(packed)
		if err != nil {
			t.Fatalf("%s: unpack: %v", name, err)
		}
		if !slices.Equal(got, prefixes(c.want...)) {
			t.Errorf("%s: got %v, want %v", name, got, c.want)
		}
	}
	input := prefixes("10.0.1.0/24", "10.0.0.0/24")
	before := slices.Clone(input)
	if _, err := PackCountryRanges(input); err != nil || !slices.Equal(input, before) {
		t.Fatalf("pack changed its input: %v %v", input, err)
	}
}

func TestPackCountryRangesRejects(t *testing.T) {
	for name, in := range map[string][]netip.Prefix{
		"empty":        nil,
		"invalid":      {netip.Prefix{}},
		"mapped":       prefixes("::ffff:10.0.0.0/104"),
		"mapped block": prefixes("::ffff:0:0/96"),
	} {
		if _, err := PackCountryRanges(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestUnpackCountryRangesRejects(t *testing.T) {
	ten := []byte{8, 10}
	good := rawPacked(1, ten)
	if _, err := UnpackCountryRanges(good); err != nil {
		t.Fatalf("control: %v", err)
	}
	v6 := func(bits byte, addr ...byte) []byte { return append([]byte{bits}, addr...) }
	// Seven bytes, so the last base64 character carries bits no byte uses.
	loose := rawPacked(1, []byte{16, 10, 0})
	mapped := v6(96, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff)
	for name, packed := range map[string]string{
		"empty string":           "",
		"short header":           base64.RawStdEncoding.EncodeToString([]byte{0, 0, 0}),
		"no entries":             rawPacked(0),
		"not base64":             "!!!!",
		"padded":                 base64.StdEncoding.EncodeToString([]byte{0, 0, 0, 1, 16, 10, 0}),
		"newline":                good[:4] + "\n" + good[4:],
		"carriage return":        good + "\r",
		"loose trailing bits":    loose[:len(loose)-1] + string(loose[len(loose)-1]+1),
		"count over the entries": rawPacked(2, ten),
		"huge count":             rawPacked(0xffffffff, ten),
		"truncated address":      rawPacked(1, []byte{16, 10}),
		"v4 length over 32":      rawPacked(1, []byte{33, 10, 0, 0, 0, 0}),
		"v6 length over 128":     rawPacked(0, append([]byte{129}, make([]byte, 17)...)),
		"trailing bytes":         rawPacked(1, ten, []byte{200}),
		"unused bits set":        rawPacked(1, []byte{7, 11}),
		"v4 unsorted":            rawPacked(2, []byte{8, 20}, ten),
		"v4 duplicate":           rawPacked(2, ten, ten),
		"v4 overlap":             rawPacked(2, ten, []byte{16, 10, 1}),
		"v4 siblings":            rawPacked(2, ten, []byte{8, 11}),
		"v6 unsorted":            rawPacked(0, v6(16, 0x30, 0), v6(16, 0x20, 0)),
		"v6 overlap":             rawPacked(0, v6(8, 0x20), v6(16, 0x20, 1)),
		"v6 siblings":            rawPacked(0, v6(8, 0x20), v6(8, 0x21)),
		"mapped":                 rawPacked(0, mapped),
	} {
		if got, err := UnpackCountryRanges(packed); err == nil {
			t.Errorf("%s: accepted as %v", name, got)
		}
	}
}

func FuzzUnpackCountryRanges(f *testing.F) {
	f.Add(mustPack(f, "10.0.0.0/8"))
	f.Add(mustPack(f, "0.0.0.0/0", "2001:db8::/32", "fc00::/7"))
	f.Add(mustPack(f, "192.0.2.1/32", "198.51.100.0/24", "::1/128"))
	f.Add("")
	f.Add("AAAAAQgK\n")
	f.Fuzz(func(t *testing.T, packed string) {
		got, err := UnpackCountryRanges(packed)
		if err != nil {
			return
		}
		again, err := PackCountryRanges(got)
		if err != nil {
			t.Fatalf("accepted %q but cannot pack %v: %v", packed, got, err)
		}
		if again != packed {
			t.Fatalf("accepted %q, which packs as %q", packed, again)
		}
	})
}

// countryPolicy is a valid policy using every new field.
func countryPolicy(t testing.TB) *DestinationPolicy {
	return &DestinationPolicy{
		Rules: []DestinationRule{
			{ID: "s1", Action: RuleBlock, SourceCountries: []string{"CN", "US"}, SourceNot: true},
			{ID: "s2", Action: RuleBlock, SourceCountries: []string{"CN"}, SourceExtraCIDRs: []string{"203.0.113.0/24"}},
			{ID: "s3", Action: RuleObserve, SourceExtraCIDRs: []string{"198.51.100.0/24"}, SourceNot: true},
		},
		Countries: []CountryRanges{
			{Code: "CN", Ranges: mustPack(t, "1.0.1.0/24", "2001:250::/31")},
			{Code: "US", Ranges: mustPack(t, "3.0.0.0/8")},
		},
	}
}

func TestValidateDestinationPolicyCountries(t *testing.T) {
	if err := ValidateDestinationPolicy(countryPolicy(t)); err != nil {
		t.Fatalf("valid policy: %v", err)
	}
	mixed := validPolicy()
	mixed.Rules[0].SourceCIDRs, mixed.Rules[0].SourceCountries = nil, []string{"CN"}
	mixed.Countries = countryPolicy(t).Countries[:1]
	if err := ValidateDestinationPolicy(mixed); err != nil {
		t.Fatalf("countries only, with inbounds: %v", err)
	}
	all := countryPolicy(t)
	all.Rules[0].SourceExtraCIDRs = []string{"2001:db8::/32", "203.0.113.0/24"}
	if err := ValidateDestinationPolicy(all); err != nil {
		t.Fatalf("negated countries and extra cidrs: %v", err)
	}
	cidrs := []string{"192.0.2.0/24"}
	for name, mutate := range map[string]func(p *DestinationPolicy){
		// An old agent ignores the new fields, so a rule that uses one must
		// leave it no source to read: it then refuses the rule.
		"source_cidrs with countries":     func(p *DestinationPolicy) { p.Rules[1].SourceCIDRs = cidrs },
		"source_cidrs with source_not":    func(p *DestinationPolicy) { p.Rules[2].SourceCIDRs = cidrs },
		"source_cidrs with extra and not": func(p *DestinationPolicy) { p.Rules[2].SourceExtraCIDRs, p.Rules[2].SourceCIDRs = cidrs, cidrs },
		"negated source_cidrs only":       func(p *DestinationPolicy) { p.Rules[2].SourceExtraCIDRs, p.Rules[2].SourceCIDRs = nil, cidrs },
		"source_cidrs with extra only": func(p *DestinationPolicy) {
			p.Rules[2].SourceNot, p.Rules[2].SourceCIDRs = false, cidrs
		},
		// Without countries or source_not it is an old-style rule.
		"extra cidrs alone":   func(p *DestinationPolicy) { p.Rules[2].SourceNot = false },
		"extra not canonical": func(p *DestinationPolicy) { p.Rules[2].SourceExtraCIDRs = []string{"192.0.2.1/24"} },
		"extra unsorted":      func(p *DestinationPolicy) { p.Rules[2].SourceExtraCIDRs = []string{"198.51.100.0/24", "192.0.2.0/24"} },
		"extra duplicate":     func(p *DestinationPolicy) { p.Rules[2].SourceExtraCIDRs = []string{"192.0.2.0/24", "192.0.2.0/24"} },
		"extra ipv4-mapped":   func(p *DestinationPolicy) { p.Rules[2].SourceExtraCIDRs = []string{"::ffff:192.0.2.0/120"} },
		"extra cidrs on p rule": func(p *DestinationPolicy) {
			p.Rules = append(p.Rules, DestinationRule{ID: "p1", Action: RuleObserve, Ports: "25", SourceExtraCIDRs: cidrs})
		},
		"extra cidrs on g rule": func(p *DestinationPolicy) {
			p.Rules = slices.Insert(p.Rules, 2, DestinationRule{ID: "g1", Action: RuleBlock, Subjects: []SubjectKey{"usr_1"}, CatchAll: true, SourceExtraCIDRs: cidrs})
		},
		"table unsorted":  func(p *DestinationPolicy) { slices.Reverse(p.Countries) },
		"table duplicate": func(p *DestinationPolicy) { p.Countries = append(p.Countries, p.Countries[1]) },
		"code lowercase": func(p *DestinationPolicy) {
			p.Countries[1].Code = "us"
			p.Rules[0].SourceCountries = []string{"CN", "us"}
		},
		"code three letters": func(p *DestinationPolicy) {
			p.Countries[1].Code = "USA"
			p.Rules[0].SourceCountries = []string{"CN", "USA"}
		},
		"code digit": func(p *DestinationPolicy) {
			p.Countries[1].Code = "U1"
			p.Rules[0].SourceCountries = []string{"CN", "U1"}
		},
		"bad ranges":           func(p *DestinationPolicy) { p.Countries[0].Ranges = "AAAAAA" },
		"empty ranges":         func(p *DestinationPolicy) { p.Countries[0].Ranges = "" },
		"unused code":          func(p *DestinationPolicy) { p.Rules[0].SourceCountries = []string{"CN"} },
		"missing code":         func(p *DestinationPolicy) { p.Countries = p.Countries[:1] },
		"no table":             func(p *DestinationPolicy) { p.Countries = nil },
		"table with no rules":  func(p *DestinationPolicy) { p.Rules = []DestinationRule{} },
		"rule codes unsorted":  func(p *DestinationPolicy) { p.Rules[0].SourceCountries = []string{"US", "CN"} },
		"rule codes duplicate": func(p *DestinationPolicy) { p.Rules[0].SourceCountries = []string{"CN", "CN", "US"} },
		"source_not alone":     func(p *DestinationPolicy) { p.Rules[2].SourceExtraCIDRs = nil },
		"countries on p rule": func(p *DestinationPolicy) {
			p.Rules = append(p.Rules, DestinationRule{ID: "p1", Action: RuleObserve, Ports: "25", SourceCountries: []string{"CN"}})
		},
		"source_not on p rule": func(p *DestinationPolicy) {
			p.Rules = append(p.Rules, DestinationRule{ID: "p1", Action: RuleObserve, Ports: "25", SourceNot: true})
		},
		"countries on g rule": func(p *DestinationPolicy) {
			p.Rules = slices.Insert(p.Rules, 2, DestinationRule{ID: "g1", Action: RuleBlock, Subjects: []SubjectKey{"usr_1"}, CatchAll: true, SourceCountries: []string{"CN"}})
		},
		"source_not on g rule": func(p *DestinationPolicy) {
			p.Rules = slices.Insert(p.Rules, 2, DestinationRule{ID: "g1", Action: RuleBlock, Subjects: []SubjectKey{"usr_1"}, CatchAll: true, SourceNot: true})
		},
	} {
		p := countryPolicy(t)
		mutate(p)
		if err := ValidateDestinationPolicy(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// spaced is n IPv4 /24s with a gap after each, so none merge.
func spaced(first, n int) []netip.Prefix {
	out := make([]netip.Prefix, n)
	for i := range out {
		v := uint32(1<<24) + uint32(first+i)*512
		out[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, v))), 24)
	}
	return out
}

func TestCountryLimits(t *testing.T) {
	// /24s, four bytes each: MaxPolicyCountryRanges of them is about 2.1 MiB
	// encoded, inside MaxPolicyBytes, so the entry limit is what is measured.
	wide := func(first, n int) string {
		list := make([]netip.Prefix, n)
		for i := range list {
			v := uint32(first+i) << 9
			list[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, v))), 24)
		}
		packed, err := PackCountryRanges(list)
		if err != nil {
			t.Fatal(err)
		}
		return packed
	}
	policy := func(table ...CountryRanges) *DestinationPolicy {
		rule := DestinationRule{ID: "s1", Action: RuleBlock}
		for _, country := range table {
			rule.SourceCountries = append(rule.SourceCountries, country.Code)
		}
		return &DestinationPolicy{Rules: []DestinationRule{rule}, Countries: table}
	}
	t.Run("large table", func(t *testing.T) {
		packed, err := PackCountryRanges(spaced(0, 250000))
		if err != nil {
			t.Fatal(err)
		}
		if err := ValidateDestinationPolicy(policy(CountryRanges{"CN", packed})); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("ranges summed over the table", func(t *testing.T) {
		half := MaxPolicyCountryRanges / 2
		p := policy(CountryRanges{"CN", wide(0, half)}, CountryRanges{"US", wide(0, half)})
		if err := ValidateDestinationPolicy(p); err != nil {
			t.Fatalf("rejected exactly the limit: %v", err)
		}
		p.Countries[1].Ranges = wide(0, half+1)
		err := ValidateDestinationPolicy(p)
		if err == nil || !strings.Contains(err.Error(), "ranges") {
			t.Fatalf("one range over the limit: %v", err)
		}
		if _, err := PackCountryRanges(spaced(0, MaxPolicyCountryRanges+1)); err == nil {
			t.Fatal("packed over the limit")
		}
	})
	t.Run("source cidrs and extra cidrs are summed", func(t *testing.T) {
		half := MaxPolicySourceCIDRs / 2
		p := &DestinationPolicy{Rules: []DestinationRule{
			{ID: "s1", Action: RuleBlock, SourceCIDRs: sortedV4(half)},
			{ID: "s2", Action: RuleBlock, SourceExtraCIDRs: sortedV4(half), SourceNot: true},
		}}
		if err := ValidateDestinationPolicy(p); err != nil {
			t.Fatalf("rejected exactly the limit: %v", err)
		}
		p.Rules[1].SourceExtraCIDRs = sortedV4(half + 1)
		err := ValidateDestinationPolicy(p)
		if err == nil || !strings.Contains(err.Error(), "source cidrs") {
			t.Fatalf("one over the limit: %v", err)
		}
	})
	t.Run("countries", func(t *testing.T) {
		var table []CountryRanges
		for i := 0; i <= MaxPolicyCountries; i++ {
			table = append(table, CountryRanges{string([]byte{byte('A' + i/26), byte('A' + i%26)}), mustPack(t, "10.0.0.0/8")})
		}
		if err := ValidateDestinationPolicy(policy(table[:MaxPolicyCountries]...)); err != nil {
			t.Fatalf("rejected exactly the limit: %v", err)
		}
		if err := ValidateDestinationPolicy(policy(table...)); err == nil {
			t.Fatal("accepted one country over the limit")
		}
	})
}

// The new fields are the absence of bytes when unused, so no digest moves.
func TestDigest_CountriesUnusedUnchanged(t *testing.T) {
	p := validPolicy()
	p.Countries = []CountryRanges{}
	encoded := string(mustMarshal(t, p))
	for _, field := range []string{"countries", "source_countries", "source_extra_cidrs", "source_not"} {
		if strings.Contains(encoded, field) {
			t.Fatalf("%s is encoded when unused: %s", field, encoded)
		}
	}
	// Pinned before the fields were added (the policy of TestDigest_AsIsUnchanged).
	const want = "8981e141555807a9d8e9487203e52cb00120dfa0bc8f6220193e8d86e2a2b3b5"
	if got := PolicyDigest(p); got != want {
		t.Fatalf("digest = %s, want %s", got, want)
	}
	used := countryPolicy(t)
	encoded = string(mustMarshal(t, used))
	for _, field := range []string{`"countries":[{"code":"CN","ranges":"`, `"source_countries":["CN","US"]`, `"source_not":true`, `"source_extra_cidrs":["203.0.113.0/24"]`} {
		if !strings.Contains(encoded, field) {
			t.Fatalf("%s is not encoded: %s", field, encoded)
		}
	}
	var decoded DestinationPolicy
	if err := json.Unmarshal([]byte(encoded), &decoded); err != nil || PolicyDigest(&decoded) != PolicyDigest(used) {
		t.Fatalf("round trip: %v", err)
	}
}

func TestMatchDestinationCountries(t *testing.T) {
	entry := func(p *DestinationPolicy, source string) (MatchStepResult, string) {
		step := MatchDestination(p, MatchInput{Source: source, Target: "example.com"}).Steps[0]
		return step.Result, step.Entry
	}
	one := func(rule DestinationRule) *DestinationPolicy {
		rule.ID, rule.Action = "s1", RuleBlock
		return &DestinationPolicy{Rules: []DestinationRule{rule}, Countries: countryPolicy(t).Countries}
	}
	in := one(DestinationRule{SourceCountries: []string{"CN", "US"}, SourceExtraCIDRs: []string{"1.0.1.0/28"}})
	not := one(DestinationRule{SourceCountries: []string{"CN", "US"}, SourceNot: true})
	broken := one(DestinationRule{SourceCountries: []string{"CN", "ZZ"}})
	brokenNot := one(DestinationRule{SourceCountries: []string{"CN", "ZZ"}, SourceNot: true})
	for _, c := range []struct {
		name   string
		policy *DestinationPolicy
		source string
		result MatchStepResult
		entry  string
	}{
		{"cidr wins the entry", in, "1.0.1.5", StepHit, "1.0.1.0/28"},
		{"first of a range", in, "1.0.1.16", StepHit, "geoip:CN"},
		{"last of a range", in, "1.0.1.255", StepHit, "geoip:CN"},
		{"after a range", in, "1.0.2.0", StepMiss, ""},
		{"before a range", in, "1.0.0.255", StepMiss, ""},
		{"v6", in, "2001:251::1", StepHit, "geoip:CN"},
		{"second country", in, "3.1.2.3", StepHit, "geoip:US"},
		{"negated outside", not, "8.8.8.8", StepHit, MatchEntrySourceNotInSet},
		{"negated inside", not, "3.1.2.3", StepMiss, ""},
		{"negated unknown", not, "", StepUntestable, ""},
		// A table the matcher cannot read must not invent a verdict.
		{"broken, found elsewhere", broken, "1.0.1.9", StepHit, "geoip:CN"},
		{"broken, not found", broken, "8.8.8.8", StepUntestable, ""},
		{"broken negated, found elsewhere", brokenNot, "1.0.1.9", StepMiss, ""},
		{"broken negated, not found", brokenNot, "8.8.8.8", StepUntestable, ""},
	} {
		if result, got := entry(c.policy, c.source); result != c.result || got != c.entry {
			t.Errorf("%s: got (%s, %q), want (%s, %q)", c.name, result, got, c.result, c.entry)
		}
	}
}

func TestCapabilitySourceCountriesIsNotAnUpgradeCapability(t *testing.T) {
	if CapabilitySourceCountries != "policy.source.countries.v1" {
		t.Fatalf("capability = %q", CapabilitySourceCountries)
	}
	if slices.Contains(AgentUpgradeCapabilities(), CapabilitySourceCountries) {
		t.Fatal("an old agent would be held back from upgrading")
	}
}
