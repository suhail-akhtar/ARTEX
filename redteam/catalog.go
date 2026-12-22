package redteam

import (
	"embed"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Author: Suhail Akhtar — Enhancement: ATT&CK technique catalog for the ARTEX
// Red execution layer (authorized adversary emulation).

// techniqueScripts embeds the Python technique and cleanup scripts. They use
// the Python 3 standard library only (see scripts/netprobe.py), so they run in
// the panel container and in the worker image without extra dependencies.
//
//go:embed scripts/*.py
var techniqueScripts embed.FS

// ParamSpec describes one parameter of a technique.
type ParamSpec struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Required    bool   `json:"required"`
	Default     string `json:"default,omitempty"`
	Example     string `json:"example,omitempty"`
}

// Technique is one executable ATT&CK technique (an Atomic-like ability) in the
// catalog. Each one maps to an embedded Python script and, for actions that
// change the target, a cleanup script.
type Technique struct {
	ID            string      `json:"id"`
	Name          string      `json:"name"`
	Tactic        string      `json:"tactic"`
	TacticName    string      `json:"tactic_name"`
	Risk          RiskClass   `json:"risk"`
	Summary       string      `json:"summary"`
	Params        []ParamSpec `json:"params,omitempty"`
	TimeoutSecond int         `json:"timeout_seconds"`
	Cleanup       string      `json:"cleanup,omitempty"`
	Reference     string      `json:"reference"`
}

// HasCleanup reports whether the technique ships a cleanup script.
func (t Technique) HasCleanup() bool {
	_, err := ReadTechniqueScript(t.ID, true)
	return err == nil
}

// Timeout returns the bounded execution timeout of the technique.
func (t Technique) Timeout() time.Duration {
	s := t.TimeoutSecond
	if s < 5 {
		s = 5
	}
	if s > 300 {
		s = 300
	}
	return time.Duration(s) * time.Second
}

// catalog is the ordered catalog (kill-chain order: Discovery → Initial Access
// → Credential Access → Execution → Persistence → Lateral Movement →
// Collection → C2 → Exfiltration → Impact).
var catalog = []Technique{
	{
		ID: "T1046", Name: "Network Service Discovery", Tactic: "TA0007", TacticName: "Discovery", Risk: RiskR0,
		Summary:       "TCP connect sweep of the target's common service ports; reports every open port and its connect latency.",
		TimeoutSecond: 120,
		Params: []ParamSpec{
			{Name: "ports", Description: "Comma-separated ports or ranges (default: 44 common service ports)", Example: "22,80,443,8000-8010"},
			{Name: "timeout_ms", Description: "Per-port connect timeout in ms (200-5000)", Default: "1500", Example: "1000"},
		},
		Reference: "https://attack.mitre.org/techniques/T1046/",
	},
	{
		ID: "T1018", Name: "Remote System Discovery", Tactic: "TA0007", TacticName: "Discovery", Risk: RiskR0,
		Summary:       "Confirms live hosts by probing a short list of service ports and resolving each PTR record. With a cidr, sweeps the whole in-scope subnet (every address re-checked against the rules of engagement and capped at max_hosts) and returns an alive-host map.",
		TimeoutSecond: 180,
		Params: []ParamSpec{
			{Name: "ports", Description: "Comma-separated liveness probe ports", Default: "22,80,443,445,3389,5985,5986,139,135", Example: "22,445"},
			{Name: "cidr", Description: "In-scope subnet to sweep (every host is re-validated against the RoE; capped at max_hosts). The action target remains a single in-scope anchor host.", Example: "198.51.100.0/24"},
		},
		Reference: "https://attack.mitre.org/techniques/T1018/",
	},
	{
		ID: "T1082", Name: "System Information Discovery", Tactic: "TA0007", TacticName: "Discovery", Risk: RiskR0,
		Summary:       "Collects service fingerprints from open ports: SSH banners, HTTP Server/X-Powered-By headers, TLS certificate metadata, SMB negotiation and RDP protocol selection.",
		TimeoutSecond: 90,
		Params: []ParamSpec{
			{Name: "ports", Description: "Comma-separated ports to fingerprint", Default: "22,80,443,445,3389,8000,8080,8443,3000,5985,11434", Example: "80,443,445,3389"},
			{Name: "tls", Description: "Force TLS for a non-standard port (1 = yes)", Example: "1"},
			{Name: "rdp", Description: "Treat a non-standard port as RDP (1 = yes)", Example: "1"},
		},
		Reference: "https://attack.mitre.org/techniques/T1082/",
	},
	{
		ID: "T1135", Name: "Network Share Discovery", Tactic: "TA0007", TacticName: "Discovery", Risk: RiskR0,
		Summary:       "SMB2 negotiation: dialect, signing required/enabled (SecurityMode), anonymous null session and tree connect to candidate share names (IPC$, C$, ADMIN$, SYSVOL, ...).",
		TimeoutSecond: 60,
		Params: []ParamSpec{
			{Name: "port", Description: "SMB port", Default: "445", Example: "445"},
			{Name: "shares", Description: "Candidate share names to try", Default: "IPC$,C$,ADMIN$,SYSVOL,NETLOGON,Users,Share,Data"},
		},
		Reference: "https://attack.mitre.org/techniques/T1135/",
	},
	{
		ID: "T1087.002", Name: "Domain Account Discovery", Tactic: "TA0007", TacticName: "Discovery", Risk: RiskR0,
		Summary:       "Anonymous LDAP rootDSE read and unsigned simple-bind probe (signing check), plus Kerberos AS-REQ username probing against the KDC.",
		TimeoutSecond: 120,
		Params: []ParamSpec{
			{Name: "domain", Description: "Kerberos realm / DNS domain (derived from LDAP rootDSE when empty)", Example: "lab.example.test"},
			{Name: "ldap_port", Description: "LDAP port", Default: "389", Example: "389"},
			{Name: "kdc_port", Description: "Kerberos KDC port", Default: "88", Example: "88"},
			{Name: "usernames", Description: "Comma-separated candidate usernames for AS-REQ probing (default: 12 common names)", Example: "administrator,svc_backup"},
		},
		Reference: "https://attack.mitre.org/techniques/T1087/002/",
	},
	{
		ID: "T1078", Name: "Valid Accounts", Tactic: "TA0001", TacticName: "Initial Access", Risk: RiskR1,
		Summary:       "Validates one username/password pair over SSH with the fixed harmless command id and reports whether the account authenticates (safe validation; it cannot run an arbitrary command — use T1021.004 at R2 for that).",
		TimeoutSecond: 45,
		Params: []ParamSpec{
			{Name: "username", Description: "Account name", Required: true, Example: "operator"},
			{Name: "password", Description: "Password for the account", Required: true},
			{Name: "port", Description: "SSH port", Default: "22", Example: "22"},
		},
		Reference: "https://attack.mitre.org/techniques/T1078/",
	},
	{
		ID: "T1110.001", Name: "Password Guessing", Tactic: "TA0006", TacticName: "Credential Access", Risk: RiskR2,
		Summary:       "Sprays up to 50 candidate passwords across one or more accounts over SSH in a bounded parallel pool; stops at the first match, time-boxed so it always returns evidence (the harmless id command is the only probe).",
		TimeoutSecond: 240,
		Params: []ParamSpec{
			{Name: "username", Description: "Single account name (use usernames for several)", Example: "operator"},
			{Name: "usernames", Description: "Comma-separated account names to spray (max 20; overrides username)", Example: "operator,svc_backup"},
			{Name: "passwords", Description: "Comma-separated candidate passwords (max 50)", Required: true},
			{Name: "port", Description: "SSH port", Default: "22"},
			{Name: "workers", Description: "Parallel attempts (1-16; lower is quieter and reduces lockout risk)", Default: "8", Example: "4"},
			{Name: "per_attempt_ms", Description: "Per-attempt SSH timeout in ms (2000-30000)", Default: "12000"},
			{Name: "stop_after_failures", Description: "Abort the spray after this many failed attempts (0 disables; lockout guard)", Default: "0", Example: "10"},
		},
		Reference: "https://attack.mitre.org/techniques/T1110/001/",
	},
	{
		ID: "T1021.004", Name: "Remote Services: SSH", Tactic: "TA0008", TacticName: "Lateral Movement", Risk: RiskR2,
		Summary:       "Runs one command on the target over SSH password authentication (default: id; hostname; uname -a) and records the output.",
		TimeoutSecond: 60,
		Params: []ParamSpec{
			{Name: "username", Description: "Account name", Required: true},
			{Name: "password", Description: "Password for the account", Required: true},
			{Name: "port", Description: "SSH port", Default: "22"},
			{Name: "command", Description: "Command to run on the target", Default: "id; hostname; uname -a"},
		},
		Reference: "https://attack.mitre.org/techniques/T1021/004/",
	},
	{
		ID: "T1053.003", Name: "Scheduled Task/Job: Cron", Tactic: "TA0003", TacticName: "Persistence", Risk: RiskR3,
		Summary:       "Installs a marked cron entry on the target over SSH that appends a heartbeat every minute; the entry and heartbeat are removable by the cleanup script.",
		TimeoutSecond: 60,
		Cleanup:       "Cleanup script removes the marked cron entry and the heartbeat file over SSH.",
		Params: []ParamSpec{
			{Name: "username", Description: "Account name", Required: true},
			{Name: "password", Description: "Password for the account", Required: true},
			{Name: "port", Description: "SSH port", Default: "22"},
			{Name: "cron_spec", Description: "Five-field cron schedule", Default: "* * * * *"},
			{Name: "marker", Description: "Marker used to name and remove the entry (default: artex-red-<action id>)"},
		},
		Reference: "https://attack.mitre.org/techniques/T1053/003/",
	},
	{
		ID: "T1059.004", Name: "Command and Scripting Interpreter: Unix Shell", Tactic: "TA0002", TacticName: "Execution", Risk: RiskR3,
		Summary:       "Drops a shell script at /tmp/artex-red-<marker>.sh on the target over SSH and executes it; the cleanup script deletes it.",
		TimeoutSecond: 60,
		Cleanup:       "Cleanup script removes /tmp/artex-red-<marker>.sh over SSH.",
		Params: []ParamSpec{
			{Name: "username", Description: "Account name", Required: true},
			{Name: "password", Description: "Password for the account", Required: true},
			{Name: "port", Description: "SSH port", Default: "22"},
			{Name: "script", Description: "Shell script content (default: id; hostname; uname -a)"},
			{Name: "marker", Description: "Marker used in the script path (default: artex-red-<action id>)"},
		},
		Reference: "https://attack.mitre.org/techniques/T1059/004/",
	},
	{
		ID: "T1570", Name: "Lateral Tool Transfer", Tactic: "TA0008", TacticName: "Lateral Movement", Risk: RiskR3,
		Summary:       "Copies a synthetic payload to /tmp on the target over SCP and verifies its SHA-256; the cleanup script removes it.",
		TimeoutSecond: 90,
		Cleanup:       "Cleanup script removes the transferred file over SSH.",
		Params: []ParamSpec{
			{Name: "username", Description: "Account name", Required: true},
			{Name: "password", Description: "Password for the account", Required: true},
			{Name: "port", Description: "SSH port", Default: "22"},
			{Name: "dest_path", Description: "Destination path under /tmp", Example: "/tmp/artex-red-transfer.txt"},
			{Name: "marker", Description: "Marker used in the default destination name"},
		},
		Reference: "https://attack.mitre.org/techniques/T1570/",
	},
	{
		ID: "T1005", Name: "Data from Local System", Tactic: "TA0009", TacticName: "Collection", Risk: RiskR3,
		Summary:       "Reads up to 4 KiB of one file on the target over SSH and records its size, SHA-256 and a preview.",
		TimeoutSecond: 60,
		Params: []ParamSpec{
			{Name: "username", Description: "Account name", Required: true},
			{Name: "password", Description: "Password for the account", Required: true},
			{Name: "port", Description: "SSH port", Default: "22"},
			{Name: "path", Description: "Absolute file path to read", Default: "/etc/hostname"},
		},
		Reference: "https://attack.mitre.org/techniques/T1005/",
	},
	{
		ID: "T1071.001", Name: "Application Layer Protocol: Web Protocols", Tactic: "TA0011", TacticName: "Command and Control", Risk: RiskR3,
		Summary:       "Sends bounded HTTP beacon requests to an in-scope URL with a per-session token header and records status and latency (C2 over HTTP).",
		TimeoutSecond: 120,
		Params: []ParamSpec{
			{Name: "url", Description: "Absolute http(s) beacon URL on an in-scope host", Required: true, Example: "http://198.51.100.10:8080/health"},
			{Name: "count", Description: "Number of beacon requests (1-20)", Default: "3"},
			{Name: "interval_ms", Description: "Delay between beacons in ms (0-5000)", Default: "300"},
			{Name: "marker", Description: "Session marker in the beacon header"},
		},
		Reference: "https://attack.mitre.org/techniques/T1071/001/",
	},
	{
		ID: "T1041", Name: "Exfiltration Over C2 Channel", Tactic: "TA0010", TacticName: "Exfiltration", Risk: RiskR4,
		Summary:       "POSTs a synthetic payload to an in-scope URL and records the status, bytes sent and response preview (exfiltration proof).",
		TimeoutSecond: 60,
		Params: []ParamSpec{
			{Name: "url", Description: "Absolute http(s) URL on an in-scope host", Required: true, Example: "http://198.51.100.10:8080/collect"},
			{Name: "method", Description: "POST or PUT", Default: "POST"},
			{Name: "data", Description: "Payload body (default: a synthetic ARTEX-RED-EXFIL token)"},
			{Name: "marker", Description: "Marker sent in the X-ArtEx-Exfil header"},
		},
		Reference: "https://attack.mitre.org/techniques/T1041/",
	},
	{
		ID: "T1499.004", Name: "Endpoint Denial of Service: Application or System Exploitation", Tactic: "TA0040", TacticName: "Impact", Risk: RiskR4,
		Summary:       "Bounded HTTP request burst to an in-scope URL (max 200 requests, concurrency max 20) with status counts and p50/p95/max latency.",
		TimeoutSecond: 180,
		Params: []ParamSpec{
			{Name: "url", Description: "Absolute http(s) URL on an in-scope host", Required: true, Example: "http://198.51.100.10:8080/"},
			{Name: "requests", Description: "Total requests (1-200)", Default: "30"},
			{Name: "concurrency", Description: "Concurrent workers (1-20)", Default: "5"},
			{Name: "method", Description: "GET, HEAD or POST", Default: "GET"},
			{Name: "timeout_ms", Description: "Per-request timeout in ms", Default: "8000"},
		},
		Reference: "https://attack.mitre.org/techniques/T1499/004/",
	},
	{
		ID: "T1485", Name: "Data Destruction", Tactic: "TA0040", TacticName: "Impact", Risk: RiskR4,
		Summary:       "Writes, then deletes, a canary file under /tmp on the target over SSH and confirms the file is gone; the cleanup script removes it if still present.",
		TimeoutSecond: 60,
		Cleanup:       "Cleanup script removes the canary file under /tmp over SSH (idempotent).",
		Params: []ParamSpec{
			{Name: "username", Description: "Account name", Required: true},
			{Name: "password", Description: "Password for the account", Required: true},
			{Name: "port", Description: "SSH port", Default: "22"},
			{Name: "path", Description: "Canary path under /tmp", Example: "/tmp/artex-red-canary.txt"},
			{Name: "marker", Description: "Marker written into the canary and used in the default path"},
		},
		Reference: "https://attack.mitre.org/techniques/T1485/",
	},
}

// TechniqueCatalog returns a copy of the catalog in kill-chain order.
func TechniqueCatalog() []Technique {
	out := make([]Technique, len(catalog))
	copy(out, catalog)
	return out
}

// LookupTechnique returns the catalog entry for an ATT&CK id.
func LookupTechnique(id string) (Technique, bool) {
	id = strings.ToUpper(strings.TrimSpace(id))
	for _, t := range catalog {
		if t.ID == id {
			return t, true
		}
	}
	return Technique{}, false
}

// MergeTechniqueParams validates an action's parameters against the technique's
// parameter specs, applies defaults and returns the resolved set.
func MergeTechniqueParams(tech Technique, params map[string]string) (map[string]string, error) {
	known := make(map[string]ParamSpec, len(tech.Params))
	for _, spec := range tech.Params {
		known[spec.Name] = spec
	}
	for key := range params {
		if _, ok := known[key]; !ok {
			return nil, invalid("params."+key, "is not a parameter of %s", tech.ID)
		}
	}
	out := make(map[string]string, len(tech.Params))
	for _, spec := range tech.Params {
		v := strings.TrimSpace(params[spec.Name])
		if v == "" {
			v = spec.Default
		}
		if v == "" && spec.Required {
			return nil, invalid("params."+spec.Name, "is required for %s (%s)", tech.ID, tech.Name)
		}
		if v != "" {
			out[spec.Name] = v
		}
	}
	if u, ok := out["url"]; ok {
		if _, err := URLHost(u); err != nil {
			return nil, invalid("params.url", "%s", err.Error())
		}
	}
	return out, nil
}

// ValidateTechniqueParams reports whether params satisfy the technique spec.
func ValidateTechniqueParams(tech Technique, params map[string]string) error {
	_, err := MergeTechniqueParams(tech, params)
	return err
}

// RiskRank orders the risk classes from least to most intrusive (R0 = 0 …
// R4 = 4; unknown classes = -1).
func RiskRank(r RiskClass) int {
	switch r {
	case RiskR0:
		return 0
	case RiskR1:
		return 1
	case RiskR2:
		return 2
	case RiskR3:
		return 3
	case RiskR4:
		return 4
	default:
		return -1
	}
}

// ValidateTechniqueRisk requires an action's declared risk class to be at least
// the catalog technique's intrinsic class, so a catalog R3/R4 technique cannot
// be proposed as R0 to bypass operator approval and cleanup.
func ValidateTechniqueRisk(tech Technique, declared RiskClass) error {
	if RiskRank(declared) < RiskRank(tech.Risk) {
		return invalid("risk", "technique %s (%s) is %s; declare risk %s or higher", tech.ID, tech.Name, tech.Risk, tech.Risk)
	}
	return nil
}

// ValidateProvidedParams checks the parameters an action proposes: every given
// key must belong to the technique and a url must be an absolute http(s) URL.
// Required parameters are enforced when the action is executed
// (MergeTechniqueParams), so a planner may propose the action first.
func ValidateProvidedParams(tech Technique, params map[string]string) error {
	known := make(map[string]bool, len(tech.Params))
	for _, spec := range tech.Params {
		known[spec.Name] = true
	}
	for key := range params {
		if !known[key] {
			return invalid("params."+key, "is not a parameter of %s", tech.ID)
		}
	}
	if u := strings.TrimSpace(params["url"]); u != "" {
		if _, err := URLHost(u); err != nil {
			return invalid("params.url", "%s", err.Error())
		}
	}
	return nil
}

// techniqueScriptPath is the embedded file name of a technique's script, for
// example T1046 → t1046.py and T1087.002 → t1087_002.py.
func techniqueScriptPath(id string, cleanup bool) string {
	name := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(id), ".", "_"))
	if cleanup {
		return "scripts/cleanup_" + name + ".py"
	}
	return "scripts/" + name + ".py"
}

// ReadTechniqueScript returns the embedded Python source for a technique (or
// its cleanup script).
func ReadTechniqueScript(id string, cleanup bool) (string, error) {
	raw, err := techniqueScripts.ReadFile(techniqueScriptPath(id, cleanup))
	if err != nil {
		if cleanup {
			return "", fmt.Errorf("technique %s has no cleanup script", id)
		}
		return "", fmt.Errorf("technique %s has no executor script in the catalog", id)
	}
	return string(raw), nil
}

// SharedProbeLibrarySource returns the embedded netprobe.py source. The
// network-assessment skill ships a byte-identical copy; a test keeps them in
// sync.
func SharedProbeLibrarySource() (string, error) {
	raw, err := techniqueScripts.ReadFile("scripts/netprobe.py")
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

// TechniqueIDs returns the catalog ids in order.
func TechniqueIDs() []string {
	ids := make([]string, 0, len(catalog))
	for _, t := range catalog {
		ids = append(ids, t.ID)
	}
	sort.Strings(ids)
	return ids
}
