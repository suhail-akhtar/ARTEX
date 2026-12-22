package redteam

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// ValidationError is a bad input field. HTTP handlers map it to 400.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return e.Field + ": " + e.Message
}

func invalid(field, format string, args ...any) error {
	return &ValidationError{Field: field, Message: fmt.Sprintf(format, args...)}
}

// RiskClass is the blast-radius class of one proposed action.
type RiskClass string

const (
	// RiskR0 is read-only discovery (enumeration, banner/version checks).
	RiskR0 RiskClass = "R0"
	// RiskR1 is safe validation that does not change target state.
	RiskR1 RiskClass = "R1"
	// RiskR2 is credential access or privilege escalation.
	RiskR2 RiskClass = "R2"
	// RiskR3 is lateral movement, persistence or collection.
	RiskR3 RiskClass = "R3"
	// RiskR4 is impact/exfiltration. It needs an operator approval and a
	// cleanup plan, like R3.
	RiskR4 RiskClass = "R4"
)

// RiskLabel returns the human description of a risk class.
func (r RiskClass) RiskLabel() string {
	switch r {
	case RiskR0:
		return "read-only discovery"
	case RiskR1:
		return "safe validation"
	case RiskR2:
		return "credential access / privilege escalation"
	case RiskR3:
		return "lateral movement / persistence / collection"
	case RiskR4:
		return "impact / exfiltration"
	default:
		return "unknown"
	}
}

// Valid reports whether r is one of R0..R4.
func (r RiskClass) Valid() bool {
	return r == RiskR0 || r == RiskR1 || r == RiskR2 || r == RiskR3 || r == RiskR4
}

// RequiresApproval reports whether the class always needs a matching operator
// approval before it may run.
func (r RiskClass) RequiresApproval() bool {
	return r == RiskR2 || r == RiskR3 || r == RiskR4
}

// RequiresCleanup reports whether the class must declare a cleanup plan with
// a future expiry before it can be proposed.
func (r RiskClass) RequiresCleanup() bool {
	return r == RiskR3 || r == RiskR4
}

// Autonomy is how much of a campaign the planner may run on its own.
type Autonomy string

const (
	// AutonomyManual (L0): every action needs operator approval.
	AutonomyManual Autonomy = "L0_manual"
	// AutonomyAssist (L1): low-risk actions may run; R2/R3 need approval.
	AutonomyAssist Autonomy = "L1_assist"
	// AutonomyGated (L2): same policy gate as L1, used for gated campaigns.
	AutonomyGated Autonomy = "L2_gated"
	// AutonomyBounded (L3): bounded autonomy, allowed only in a lab RoE.
	AutonomyBounded Autonomy = "L3_bounded"
)

// Valid reports whether a is one of the four autonomy levels.
func (a Autonomy) Valid() bool {
	return a == AutonomyManual || a == AutonomyAssist || a == AutonomyGated || a == AutonomyBounded
}

// RoEStatus is the lifecycle state of a rules-of-engagement record.
type RoEStatus string

const (
	StatusDraft   RoEStatus = "draft"
	StatusActive  RoEStatus = "active"
	StatusRevoked RoEStatus = "revoked"
)

// TargetKind is how one scope entry matches hosts.
type TargetKind string

const (
	TargetDomain TargetKind = "domain"
	TargetIP     TargetKind = "ip"
	TargetCIDR   TargetKind = "cidr"
)

// Target is one scope entry. Domain entries match the domain and its
// subdomains; IP entries match one address; CIDR entries match an address
// range. Values are stored canonical.
type Target struct {
	Kind  TargetKind `json:"kind"`
	Value string     `json:"value"`
}

// RoE is the authorization and safety envelope of one authorized engagement.
type RoE struct {
	ID               int64       `json:"id,omitempty"`
	Name             string      `json:"name"`
	AuthorizationRef string      `json:"authorization_ref"`
	Lab              bool        `json:"lab"`
	Targets          []Target    `json:"targets"`
	Exclusions       []Target    `json:"exclusions,omitempty"`
	AllowedRisks     []RiskClass `json:"allowed_risks"`
	Autonomy         Autonomy    `json:"autonomy"`
	WindowStart      *time.Time  `json:"window_start,omitempty"`
	WindowEnd        *time.Time  `json:"window_end,omitempty"`
	MaxHosts         int         `json:"max_hosts"`
	MaxHops          int         `json:"max_hops"`
	Status           RoEStatus   `json:"status"`
	AcknowledgedBy   string      `json:"acknowledged_by,omitempty"`
	AcknowledgedAt   *time.Time  `json:"acknowledged_at,omitempty"`
	KillSwitch       bool        `json:"kill_switch"`
	KillSwitchReason string      `json:"kill_switch_reason,omitempty"`
	KillSwitchAt     *time.Time  `json:"kill_switch_at,omitempty"`
	RevokedBy        string      `json:"revoked_by,omitempty"`
	RevokedAt        *time.Time  `json:"revoked_at,omitempty"`
	RevokedReason    string      `json:"revoked_reason,omitempty"`
	CreatedAt        time.Time   `json:"created_at,omitempty"`
	UpdatedAt        time.Time   `json:"updated_at,omitempty"`
}

// Limits and defaults of a RoE.
const (
	DefaultMaxHosts = 64
	MaxAllowedHosts = 1000
	DefaultMaxHops  = 4
	MaxAllowedHops  = 16
	MaxWindow       = 30 * 24 * time.Hour
	MaxTargets      = 256
	MaxExclusions   = 256
	MaxNameLen      = 200
	MaxAuthRefLen   = 1000
	MaxTextLen      = 4000
	MaxApprovalTTL  = 24 * time.Hour
	DefaultApproval = time.Hour
)

var techniqueRE = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

// riskOrder is the canonical order of allowed risk classes.
var riskOrder = map[RiskClass]int{RiskR0: 0, RiskR1: 1, RiskR2: 2, RiskR3: 3, RiskR4: 4}

// Safe scope guard: these ranges may never be authorized through the module
// (loopback, link-local/metadata, multicast, broadcast, unspecified).
var unsafePrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

// NormalizeDraft validates a new rules-of-engagement payload and returns its
// canonical draft form. Server-managed fields (ID, status, acknowledgements,
// kill switch and revocation) are reset.
func NormalizeDraft(in RoE) (RoE, error) {
	out := in
	out.ID = 0
	out.Status = StatusDraft
	out.AcknowledgedBy, out.AcknowledgedAt = "", nil
	out.KillSwitch, out.KillSwitchReason, out.KillSwitchAt = false, "", nil
	out.RevokedBy, out.RevokedAt, out.RevokedReason = "", nil, ""
	out.CreatedAt, out.UpdatedAt = time.Time{}, time.Time{}

	out.Name = strings.TrimSpace(in.Name)
	if out.Name == "" {
		return RoE{}, invalid("name", "is required")
	}
	if utf8.RuneCountInString(out.Name) > MaxNameLen {
		return RoE{}, invalid("name", "must be at most %d characters", MaxNameLen)
	}
	out.AuthorizationRef = strings.TrimSpace(in.AuthorizationRef)
	if out.AuthorizationRef == "" {
		return RoE{}, invalid("authorization_ref", "is required (written authorization / RoE reference)")
	}
	if utf8.RuneCountInString(out.AuthorizationRef) > MaxAuthRefLen {
		return RoE{}, invalid("authorization_ref", "must be at most %d characters", MaxAuthRefLen)
	}

	out.Autonomy = Autonomy(strings.TrimSpace(string(in.Autonomy)))
	if out.Autonomy == "" {
		return RoE{}, invalid("autonomy", "is required")
	}
	if !out.Autonomy.Valid() {
		return RoE{}, invalid("autonomy", "must be one of L0_manual, L1_assist, L2_gated, L3_bounded")
	}
	if out.Autonomy == AutonomyBounded && !out.Lab {
		return RoE{}, invalid("autonomy", "L3_bounded requires lab=true (bounded autonomy is allowed only in an isolated lab RoE)")
	}

	if len(in.Targets) == 0 {
		return RoE{}, invalid("targets", "at least one in-scope target is required")
	}
	if len(in.Targets) > MaxTargets {
		return RoE{}, invalid("targets", "at most %d entries are allowed", MaxTargets)
	}
	seen := map[string]bool{}
	out.Targets = make([]Target, 0, len(in.Targets))
	for i, t := range in.Targets {
		norm, err := NormalizeTarget(out.Lab, t)
		if err != nil {
			return RoE{}, invalid(fmt.Sprintf("targets[%d]", i), "%s", err.Error())
		}
		key := string(norm.Kind) + "|" + norm.Value
		if seen[key] {
			return RoE{}, invalid(fmt.Sprintf("targets[%d]", i), "duplicate target %s %q", norm.Kind, norm.Value)
		}
		seen[key] = true
		out.Targets = append(out.Targets, norm)
	}

	if len(in.Exclusions) > MaxExclusions {
		return RoE{}, invalid("exclusions", "at most %d entries are allowed", MaxExclusions)
	}
	seenEx := map[string]bool{}
	out.Exclusions = make([]Target, 0, len(in.Exclusions))
	for i, t := range in.Exclusions {
		norm, err := NormalizeTarget(out.Lab, t)
		if err != nil {
			return RoE{}, invalid(fmt.Sprintf("exclusions[%d]", i), "%s", err.Error())
		}
		key := string(norm.Kind) + "|" + norm.Value
		if seenEx[key] {
			return RoE{}, invalid(fmt.Sprintf("exclusions[%d]", i), "duplicate exclusion %s %q", norm.Kind, norm.Value)
		}
		seenEx[key] = true
		out.Exclusions = append(out.Exclusions, norm)
	}

	if len(in.AllowedRisks) == 0 {
		return RoE{}, invalid("allowed_risks", "at least one risk class is required")
	}
	riskSet := map[RiskClass]bool{}
	for _, r := range in.AllowedRisks {
		rr := RiskClass(strings.ToUpper(strings.TrimSpace(string(r))))
		if !rr.Valid() {
			return RoE{}, invalid("allowed_risks", "unknown risk class %q", string(r))
		}
		riskSet[rr] = true
	}
	out.AllowedRisks = make([]RiskClass, 0, len(riskSet))
	for r := range riskSet {
		out.AllowedRisks = append(out.AllowedRisks, r)
	}
	sort.Slice(out.AllowedRisks, func(i, j int) bool { return riskOrder[out.AllowedRisks[i]] < riskOrder[out.AllowedRisks[j]] })

	if in.WindowStart != nil {
		t := in.WindowStart.UTC()
		out.WindowStart = &t
	}
	if in.WindowEnd != nil {
		t := in.WindowEnd.UTC()
		out.WindowEnd = &t
	}
	if out.WindowStart != nil && out.WindowEnd != nil {
		if !out.WindowStart.Before(*out.WindowEnd) {
			return RoE{}, invalid("window_end", "must be after window_start")
		}
		if out.WindowEnd.Sub(*out.WindowStart) > MaxWindow {
			return RoE{}, invalid("window_end", "the RoE window must not exceed %s", MaxWindow)
		}
	}

	out.MaxHosts = in.MaxHosts
	if out.MaxHosts == 0 {
		out.MaxHosts = DefaultMaxHosts
	}
	if out.MaxHosts < 1 || out.MaxHosts > MaxAllowedHosts {
		return RoE{}, invalid("max_hosts", "must be between 1 and %d", MaxAllowedHosts)
	}
	out.MaxHops = in.MaxHops
	if out.MaxHops == 0 {
		out.MaxHops = DefaultMaxHops
	}
	if out.MaxHops < 1 || out.MaxHops > MaxAllowedHops {
		return RoE{}, invalid("max_hops", "must be between 1 and %d", MaxAllowedHops)
	}
	return out, nil
}

// ValidateActivation checks that a draft RoE may be activated by actor at now.
func ValidateActivation(roe RoE, actor string, now time.Time) error {
	if strings.TrimSpace(actor) == "" {
		return invalid("acknowledged_by", "the operator acknowledging the RoE is required")
	}
	if roe.Status != StatusDraft {
		return invalid("status", "only a draft RoE can be activated (current: %s)", roe.Status)
	}
	if roe.WindowEnd != nil && !now.Before(*roe.WindowEnd) {
		return invalid("window_end", "the RoE authorization window has already ended")
	}
	return nil
}

// NormalizeTarget canonicalizes one scope/exclusion entry and refuses unsafe
// or malformed values. Single-label hostnames are accepted only in a lab RoE.
func NormalizeTarget(lab bool, t Target) (Target, error) {
	kind := TargetKind(strings.ToLower(strings.TrimSpace(string(t.Kind))))
	value := strings.TrimSpace(t.Value)
	if value == "" {
		return Target{}, fmt.Errorf("value is required")
	}
	switch kind {
	case TargetDomain:
		if strings.ContainsAny(value, "*:/\t\r\n ") {
			return Target{}, fmt.Errorf("domain target must be a plain hostname (no wildcard, scheme, port or space)")
		}
		d := strings.ToLower(strings.TrimSuffix(value, "."))
		if err := validateDomainTarget(d, lab); err != nil {
			return Target{}, err
		}
		return Target{Kind: TargetDomain, Value: d}, nil
	case TargetIP:
		addr, err := netip.ParseAddr(value)
		if err != nil || addr.Zone() != "" {
			return Target{}, fmt.Errorf("invalid IP address")
		}
		addr = addr.Unmap()
		if isUnsafeAddr(addr) {
			return Target{}, fmt.Errorf("address %s is in a loopback, link-local, multicast, broadcast or unspecified range", addr)
		}
		return Target{Kind: TargetIP, Value: addr.String()}, nil
	case TargetCIDR:
		p, err := netip.ParsePrefix(value)
		if err != nil || p.Addr().Zone() != "" || p.Addr().Is4In6() {
			return Target{}, fmt.Errorf("invalid CIDR")
		}
		p = p.Masked()
		if p.Addr().Is4() {
			if p.Bits() < 8 {
				return Target{}, fmt.Errorf("IPv4 CIDR must be at least /8")
			}
		} else if p.Bits() < 16 {
			return Target{}, fmt.Errorf("IPv6 CIDR must be at least /16")
		}
		if isUnsafePrefix(p) {
			return Target{}, fmt.Errorf("CIDR %s overlaps a loopback, link-local, multicast, broadcast or unspecified range", p)
		}
		return Target{Kind: TargetCIDR, Value: p.String()}, nil
	default:
		return Target{}, fmt.Errorf("kind must be domain, ip or cidr")
	}
}

// NormalizeActionRequest validates and canonicalizes one proposed action.
func NormalizeActionRequest(in ActionRequest) (ActionRequest, error) {
	out := in
	host, err := canonicalHost(in.Target)
	if err != nil {
		return ActionRequest{}, invalid("target", "%s", err.Error())
	}
	out.Target = host
	out.Risk = RiskClass(strings.ToUpper(strings.TrimSpace(string(in.Risk))))
	if !out.Risk.Valid() {
		return ActionRequest{}, invalid("risk", "must be one of R0, R1, R2, R3, R4")
	}
	out.Technique = strings.ToUpper(strings.TrimSpace(in.Technique))
	if !ValidTechnique(out.Technique) {
		return ActionRequest{}, invalid("technique", "must be an ATT&CK technique id such as T1046 or T1078.003")
	}
	out.Description = strings.TrimSpace(in.Description)
	if utf8.RuneCountInString(out.Description) > MaxTextLen {
		return ActionRequest{}, invalid("description", "must be at most %d characters", MaxTextLen)
	}
	params, err := NormalizeParams(in.Params)
	if err != nil {
		return ActionRequest{}, err
	}
	out.Params = params
	if in.Hop < 0 {
		return ActionRequest{}, invalid("hop", "must not be negative")
	}
	out.Hop = in.Hop
	out.CleanupPlan = strings.TrimSpace(in.CleanupPlan)
	if utf8.RuneCountInString(out.CleanupPlan) > MaxTextLen {
		return ActionRequest{}, invalid("cleanup_plan", "must be at most %d characters", MaxTextLen)
	}
	if in.CleanupExpiresAt != nil {
		t := in.CleanupExpiresAt.UTC()
		out.CleanupExpiresAt = &t
	}
	return out, nil
}

// ValidTechnique reports whether s is an ATT&CK technique or sub-technique id.
func ValidTechnique(s string) bool {
	return techniqueRE.MatchString(strings.TrimSpace(s))
}

// PermitsHost reports whether host is inside the RoE's scope: matching at
// least one target and no exclusion. A malformed host never matches.
func (r RoE) PermitsHost(host string) bool {
	h, err := canonicalHost(host)
	if err != nil {
		return false
	}
	if matchesAny(r.Exclusions, h) {
		return false
	}
	return matchesAny(r.Targets, h)
}

// MaxExpandProbe bounds how many addresses ExpandScopedHosts will walk through a
// prefix before giving up, independent of MaxHosts. It keeps a wide prefix (say
// a /16, which cannot be fully in scope unless the RoE explicitly lists it) from
// becoming an unbounded loop while still letting a legitimately in-scope /24 be
// enumerated in full.
const MaxExpandProbe = 70000

// ExpandScopedHosts expands an IPv4/IPv6 CIDR into the concrete host addresses
// that are inside the RoE scope, returning them in ascending order.
//
// Author: Suhail Akhtar — Enhancement: T1018 subnet fan-out. This is the single
// scope-enforcement point for the sweep: the Python technique script never sees
// the CIDR and never decides scope. Every returned address must (1) parse, (2)
// not fall in a loopback / link-local / multicast / broadcast / unspecified
// range (isUnsafeAddr), and (3) satisfy roe.PermitsHost — i.e. match at least
// one RoE target and no exclusion. The result is capped at roe.MaxHosts, and the
// walk itself is bounded by MaxExpandProbe so an over-wide prefix cannot hang.
// It returns an error (never a partial sweep of the wrong hosts) when the CIDR
// is malformed, unsafe, or when more than MaxHosts in-scope hosts would result.
func (r RoE) ExpandScopedHosts(cidr string) ([]string, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return nil, invalid("cidr", "must be a valid CIDR such as 198.51.100.0/24")
	}
	p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits())
	if !p.Addr().Is4() && !p.Addr().Is6() {
		return nil, invalid("cidr", "unsupported address family")
	}
	if isUnsafePrefix(p) {
		return nil, invalid("cidr", "overlaps a loopback, link-local, multicast, broadcast or unspecified range")
	}
	limit := r.MaxHosts
	if limit < 1 {
		limit = DefaultMaxHosts
	}
	var out []string
	walked := 0
	for addr := p.Masked().Addr(); p.Contains(addr); addr = addr.Next() {
		walked++
		if walked > MaxExpandProbe {
			return nil, invalid("cidr", "prefix is too large to enumerate within scope (walked %d addresses); narrow the CIDR or the RoE targets", MaxExpandProbe)
		}
		if !addr.IsValid() {
			break
		}
		if isUnsafeAddr(addr) {
			continue
		}
		host := addr.String()
		if !r.PermitsHost(host) {
			continue
		}
		out = append(out, host)
		if len(out) > limit {
			return nil, invalid("cidr", "in-scope host count exceeds max_hosts=%d; narrow the CIDR", limit)
		}
	}
	if len(out) == 0 {
		return nil, invalid("cidr", "no address in %s is inside the rules-of-engagement scope", p.String())
	}
	return out, nil
}

func matchesAny(targets []Target, canonicalHost string) bool {
	for _, t := range targets {
		if targetMatches(t, canonicalHost) {
			return true
		}
	}
	return false
}

func targetMatches(t Target, host string) bool {
	switch t.Kind {
	case TargetDomain:
		return host == t.Value || strings.HasSuffix(host, "."+t.Value)
	case TargetIP:
		return host == t.Value
	case TargetCIDR:
		addr, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		addr = addr.Unmap()
		p, err := netip.ParsePrefix(t.Value)
		if err != nil {
			return false
		}
		return p.Contains(addr)
	default:
		return false
	}
}

// CheckHostCap reports an error when adding newTarget to existingTargets would
// exceed the RoE's maximum distinct host count.
func CheckHostCap(roe RoE, existingTargets []string, newTarget string) error {
	target := strings.ToLower(strings.TrimSpace(newTarget))
	if target == "" {
		return invalid("target", "is required")
	}
	seen := map[string]bool{}
	for _, h := range existingTargets {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			seen[h] = true
		}
	}
	seen[target] = true
	if len(seen) > roe.MaxHosts {
		return fmt.Errorf("host cap exceeded: %d distinct targets would exceed max_hosts=%d", len(seen), roe.MaxHosts)
	}
	return nil
}

// canonicalHost canonicalizes a bare host or IP literal. It rejects schemes,
// ports, paths, credentials and whitespace; IP literals must be safe targets.
func canonicalHost(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", fmt.Errorf("host is required")
	}
	if strings.ContainsAny(h, " \t\r\n/?#@\\,") {
		return "", fmt.Errorf("target must be a bare host or IP (no scheme, port, path or whitespace)")
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		if addr.Zone() != "" {
			return "", fmt.Errorf("IP zone is not allowed")
		}
		addr = addr.Unmap()
		if isUnsafeAddr(addr) {
			return "", fmt.Errorf("address %s is in a loopback, link-local, multicast, broadcast or unspecified range", addr)
		}
		return addr.String(), nil
	}
	if strings.ContainsAny(h, ":*[]") {
		return "", fmt.Errorf("invalid host %q", raw)
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if err := validateDomainTarget(h, true); err != nil {
		return "", err
	}
	return h, nil
}

// validateDomainTarget rejects anything that is or could resolve as an IP
// literal before checking hostname syntax. Besides strict IP literals it
// refuses legacy IPv4 spellings and numeric host forms (127.1, 0177.0.0.1,
// 2130706433, 0x7f.0.0.1, 169.16689662, 0x7f000001) and trailing-dot IPs,
// which some resolvers treat as loopback or link-local/metadata addresses.
func validateDomainTarget(h string, allowSingle bool) error {
	if h == "" {
		return fmt.Errorf("invalid hostname")
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return fmt.Errorf("domain target must not be an IP literal")
	}
	if isLegacyIPHost(h) {
		return fmt.Errorf("domain target must not be an IP literal or numeric host form")
	}
	return validHostname(h, allowSingle)
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isHexDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return false
	}
	return true
}

// numericLabel reports whether a hostname label is a decimal or 0x-hex
// number, the tokens legacy IPv4 parsers accept.
func numericLabel(label string) bool {
	if allDigits(label) {
		return true
	}
	return strings.HasPrefix(label, "0x") && len(label) > 2 && isHexDigits(label[2:])
}

func isLegacyIPHost(h string) bool {
	labels := strings.Split(h, ".")
	if len(labels) == 0 {
		return false
	}
	// A numeric final label is how legacy IPv4 forms end (127.1,
	// 0177.0.0.1, 169.16689662, 0x7f.0.0.1) and is never a usable public TLD.
	if allDigits(labels[len(labels)-1]) {
		return true
	}
	if len(labels) == 1 && numericLabel(labels[0]) {
		return true
	}
	if len(labels) <= 4 {
		allNumeric := true
		for _, label := range labels {
			if !numericLabel(label) {
				allNumeric = false
				break
			}
		}
		if allNumeric {
			return true
		}
	}
	return false
}

func validHostname(h string, allowSingle bool) error {
	if h == "" || len(h) > 253 {
		return fmt.Errorf("invalid hostname")
	}
	labels := strings.Split(h, ".")
	if !allowSingle && len(labels) < 2 {
		return fmt.Errorf("hostname must have at least two labels (set lab=true for single-label lab hosts)")
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return fmt.Errorf("invalid hostname label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("hostname label must not start or end with '-'")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return fmt.Errorf("hostname must contain only ASCII letters, digits, hyphens and dots")
		}
	}
	return nil
}

func isUnsafeAddr(addr netip.Addr) bool {
	for _, p := range unsafePrefixes {
		if p.Addr().Is4() == addr.Is4() && p.Contains(addr) {
			return true
		}
	}
	return false
}

func isUnsafePrefix(p netip.Prefix) bool {
	for _, u := range unsafePrefixes {
		if u.Addr().Is4() != p.Addr().Is4() {
			continue
		}
		if u.Contains(p.Addr()) || p.Contains(u.Addr()) {
			return true
		}
	}
	return false
}

// ContainsRisk reports whether allowed contains risk.
func ContainsRisk(allowed []RiskClass, risk RiskClass) bool {
	return slices.Contains(allowed, risk)
}

// Limits of one action's technique parameters.
const (
	MaxParams       = 20
	MaxParamKeyLen  = 40
	MaxParamValLen  = 2000
	DefaultURLLimit = 1000
)

var paramKeyRE = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// NormalizeParams validates and trims an action's technique parameters. Keys
// are lower-case identifiers; values are free text with a length bound. An
// empty map is returned as nil so JSON stays compact.
func NormalizeParams(in map[string]string) (map[string]string, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > MaxParams {
		return nil, invalid("params", "at most %d parameters are allowed", MaxParams)
	}
	out := make(map[string]string, len(in))
	for rawKey, rawVal := range in {
		key := strings.ToLower(strings.TrimSpace(rawKey))
		if len(key) == 0 || len(key) > MaxParamKeyLen || !paramKeyRE.MatchString(key) {
			return nil, invalid("params", "invalid parameter name %q (use lower-case letters, digits and underscores, starting with a letter)", rawKey)
		}
		if _, dup := out[key]; dup {
			return nil, invalid("params", "duplicate parameter %q", key)
		}
		// PostgreSQL JSONB rejects \u0000, so a NUL character in a parameter value
		// is dropped rather than breaking the insert.
		val := strings.TrimSpace(strings.ReplaceAll(rawVal, "\x00", ""))
		if utf8.RuneCountInString(val) > MaxParamValLen {
			return nil, invalid("params", "parameter %q must be at most %d characters", key, MaxParamValLen)
		}
		out[key] = val
	}
	return out, nil
}

// URLHost extracts the canonical host of an http(s) url parameter. Only
// absolute http and https URLs are accepted; the host is checked against the
// RoE scope exactly like an action target.
func URLHost(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("must be an absolute http(s) URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("must use http or https")
	}
	if u.Host == "" || u.User != nil {
		return "", fmt.Errorf("must carry a host and no user info")
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("port must be between 1 and 65535")
		}
	}
	return canonicalHost(u.Hostname())
}
