package redteam

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Author: Suhail Akhtar — Enhancement: tests for the Red execution layer
// (ATT&CK technique catalog, parameter validation, embedded script runner and
// structured evidence).

func TestCatalogIntegrity(t *testing.T) {
	ids := map[string]bool{}
	tactics := map[string]bool{}
	risks := map[RiskClass]bool{}
	for _, tech := range TechniqueCatalog() {
		if ids[tech.ID] {
			t.Errorf("duplicate catalog id %s", tech.ID)
		}
		ids[tech.ID] = true
		if !ValidTechnique(tech.ID) {
			t.Errorf("%s is not a valid ATT&CK id", tech.ID)
		}
		if tech.Name == "" || tech.Summary == "" || tech.Tactic == "" || tech.TacticName == "" {
			t.Errorf("%s has empty metadata", tech.ID)
		}
		if !strings.HasPrefix(tech.Tactic, "TA") {
			t.Errorf("%s tactic %q is not an ATT&CK tactic id", tech.ID, tech.Tactic)
		}
		if !tech.Risk.Valid() {
			t.Errorf("%s has invalid risk %q", tech.ID, tech.Risk)
		}
		if tech.TimeoutSecond < 5 || tech.TimeoutSecond > 300 {
			t.Errorf("%s timeout %d outside 5..300", tech.ID, tech.TimeoutSecond)
		}
		if !strings.HasPrefix(tech.Reference, "https://attack.mitre.org/techniques/") {
			t.Errorf("%s reference %q", tech.ID, tech.Reference)
		}
		script, err := ReadTechniqueScript(tech.ID, false)
		if err != nil || len(strings.TrimSpace(script)) < 40 {
			t.Errorf("%s has no usable script: %v", tech.ID, err)
		}
		if (tech.Cleanup != "") != tech.HasCleanup() {
			t.Errorf("%s Cleanup summary %q but HasCleanup=%v", tech.ID, tech.Cleanup, tech.HasCleanup())
		}
		if got, ok := LookupTechnique(tech.ID); !ok || got.ID != tech.ID {
			t.Errorf("LookupTechnique(%s) failed", tech.ID)
		}
		tactics[tech.TacticName] = true
		risks[tech.Risk] = true
	}
	for _, want := range []string{"Discovery", "Initial Access", "Execution", "Persistence",
		"Credential Access", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"} {
		if !tactics[want] {
			t.Errorf("catalog misses tactic %q", want)
		}
	}
	for _, r := range []RiskClass{RiskR0, RiskR1, RiskR2, RiskR3, RiskR4} {
		if !risks[r] {
			t.Errorf("catalog misses risk class %s", r)
		}
	}
	if _, ok := LookupTechnique("T9999"); ok {
		t.Error("unknown technique found in catalog")
	}
	if _, err := ReadTechniqueScript("T9999", false); err == nil {
		t.Error("unknown technique returned a script")
	}
}

func TestMergeTechniqueParams(t *testing.T) {
	tech, ok := LookupTechnique("T1046")
	if !ok {
		t.Fatal("T1046 missing from catalog")
	}
	got, err := MergeTechniqueParams(tech, map[string]string{"ports": "80,443"})
	if err != nil {
		t.Fatalf("valid params refused: %v", err)
	}
	if got["ports"] != "80,443" || got["timeout_ms"] != "1500" {
		t.Fatalf("resolved params = %v", got)
	}
	if _, err := MergeTechniqueParams(tech, map[string]string{"bogus": "x"}); err == nil {
		t.Error("unknown parameter accepted")
	}
	exfil, _ := LookupTechnique("T1041")
	if _, err := MergeTechniqueParams(exfil, nil); err == nil {
		t.Error("missing required url accepted")
	}
	if _, err := MergeTechniqueParams(exfil, map[string]string{"url": "ftp://198.51.100.10/"}); err == nil {
		t.Error("ftp url accepted")
	}
	if _, err := MergeTechniqueParams(exfil, map[string]string{"url": "http://198.51.100.10:8080/c"}); err != nil {
		t.Errorf("valid url refused: %v", err)
	}
}

func TestValidateTechniqueRisk(t *testing.T) {
	exfil, ok := LookupTechnique("T1041")
	if !ok || exfil.Risk != RiskR4 {
		t.Fatalf("T1041 catalog risk = %s (ok=%v)", exfil.Risk, ok)
	}
	if err := ValidateTechniqueRisk(exfil, RiskR0); err == nil {
		t.Fatal("R4 technique accepted as R0")
	}
	if err := ValidateTechniqueRisk(exfil, RiskR3); err == nil {
		t.Fatal("R4 technique accepted as R3")
	}
	if err := ValidateTechniqueRisk(exfil, RiskR4); err != nil {
		t.Fatalf("R4 technique refused as R4: %v", err)
	}
	discovery, _ := LookupTechnique("T1046")
	if err := ValidateTechniqueRisk(discovery, RiskR0); err != nil {
		t.Fatalf("R0 technique refused as R0: %v", err)
	}
	if err := ValidateTechniqueRisk(discovery, RiskR2); err != nil {
		t.Fatalf("R0 technique refused as R2: %v", err)
	}
	if RiskRank(RiskR0) >= RiskRank(RiskR4) || RiskRank("R9") != -1 {
		t.Fatalf("RiskRank ordering wrong: %d %d %d", RiskRank(RiskR0), RiskRank(RiskR4), RiskRank("R9"))
	}
}

func TestT1078HasFixedValidationCommandOnly(t *testing.T) {
	tech, ok := LookupTechnique("T1078")
	if !ok {
		t.Fatal("T1078 missing from catalog")
	}
	for _, spec := range tech.Params {
		if spec.Name == "command" {
			t.Fatalf("T1078 (R1, auto-allowed) must not expose an arbitrary command parameter; got %v", tech.Params)
		}
	}
	if err := ValidateProvidedParams(tech, map[string]string{"command": "touch /tmp/PWNED"}); err == nil {
		t.Fatal("T1078 accepted a command parameter")
	}
	resolved, err := MergeTechniqueParams(tech, map[string]string{"username": "op", "password": "pw"})
	if err != nil {
		t.Fatalf("T1078 normal params refused: %v", err)
	}
	if _, has := resolved["command"]; has {
		t.Fatalf("T1078 resolved params carry command: %v", resolved)
	}
	// The arbitrary remote command capability belongs to T1021.004 (R2).
	remote, _ := LookupTechnique("T1021.004")
	if remote.Risk != RiskR2 || remote.ID != "T1021.004" {
		t.Fatalf("T1021.004 = %+v", remote)
	}
}

func TestNormalizeParamsAndR4Draft(t *testing.T) {
	if got, err := NormalizeParams(map[string]string{" Port ": " 80 "}); err != nil || got["port"] != "80" {
		t.Fatalf("NormalizeParams = %v, %v", got, err)
	}
	for _, bad := range []map[string]string{
		{"Bad-Key": "x"},
		{"": "x"},
		{"k": strings.Repeat("a", MaxParamValLen+1)},
	} {
		if _, err := NormalizeParams(bad); err == nil {
			t.Errorf("NormalizeParams(%v) accepted", bad)
		}
	}
	tooMany := map[string]string{}
	for i := 0; i <= MaxParams; i++ {
		tooMany["k"+strconv.Itoa(i)] = "x"
	}
	if _, err := NormalizeParams(tooMany); err == nil {
		t.Error("too many params accepted")
	}

	draft := RoE{
		Name: "r4", AuthorizationRef: "ROE-R4", Lab: true,
		Targets:      []Target{{Kind: TargetIP, Value: "198.51.100.10"}},
		AllowedRisks: []RiskClass{RiskR3, RiskR4, RiskR0},
		Autonomy:     AutonomyGated,
	}
	norm, err := NormalizeDraft(draft)
	if err != nil {
		t.Fatalf("R4 draft refused: %v", err)
	}
	if len(norm.AllowedRisks) != 3 || norm.AllowedRisks[0] != RiskR0 || norm.AllowedRisks[2] != RiskR4 {
		t.Fatalf("allowed risks = %v", norm.AllowedRisks)
	}
	if !RiskR4.RequiresApproval() || !RiskR4.RequiresCleanup() {
		t.Error("R4 must require approval and cleanup")
	}
}

func TestNormalizeActionParamsAndURLScope(t *testing.T) {
	req, err := NormalizeActionRequest(ActionRequest{
		Target: "198.51.100.10", Risk: RiskR4, Technique: "T1041",
		Params: map[string]string{"URL": "http://198.51.100.10:8080/collect"},
	})
	if err != nil {
		t.Fatalf("NormalizeActionRequest: %v", err)
	}
	if req.Params["url"] != "http://198.51.100.10:8080/collect" {
		t.Fatalf("params = %v", req.Params)
	}
	if _, err := NormalizeActionRequest(ActionRequest{
		Target: "198.51.100.10", Risk: RiskR0, Technique: "T1046",
		Params: map[string]string{"bad key": "x"},
	}); err == nil {
		t.Error("bad param key accepted")
	}
	host, err := URLHost("https://dc01.lab.example.test:443/path?q=1")
	if err != nil || host != "dc01.lab.example.test" {
		t.Fatalf("URLHost = %q, %v", host, err)
	}
	if _, err := URLHost("http://user:pw@198.51.100.10/"); err == nil {
		t.Error("URL with user info accepted")
	}
}

func TestParseEvidence(t *testing.T) {
	stdout := "line one\nRED_RESULT: {\"open_ports\":[80,443],\"ok\":true}\n"
	ev, out := parseEvidence(stdout)
	if ev["ok"] != true || strings.TrimSpace(out) != "line one" {
		t.Fatalf("parseEvidence = %v / %q", ev, out)
	}
	ev, out = parseEvidence("plain output only")
	if ev != nil || out != "plain output only" {
		t.Fatalf("no evidence line = %v / %q", ev, out)
	}
	ev, _ = parseEvidence("RED_RESULT: not-json\nRED_RESULT: {\"a\":1}\n")
	if ev["a"] != float64(1) {
		t.Fatalf("last evidence line = %v", ev)
	}
}

func requirePython(t *testing.T, r *LocalRunner) {
	t.Helper()
	if _, err := r.interpreter(); err != nil {
		t.Skipf("python interpreter not available: %v", err)
	}
	// Make sure probes stay direct even if the host environment defines a proxy.
	t.Setenv("ALL_PROXY", "")
	t.Setenv("all_proxy", "")
	t.Setenv("RED_PROXY", "")
	t.Setenv("NETASSESS_PROXY", "")
}

func TestLocalRunnerNetworkTechniques(t *testing.T) {
	runner := NewLocalRunner()
	requirePython(t, runner)

	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			gotBody, _ = io.ReadAll(r.Body)
		}
		w.Header().Set("Server", "artex-test/1.0")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	addr := srv.Listener.Addr().(*net.TCPAddr)
	port := strconv.Itoa(addr.Port)
	ctx := context.Background()

	// T1046 finds the open test port.
	res, err := runner.Run(ctx, RunRequest{ActionID: 1, Technique: "T1046", Target: "127.0.0.1",
		Params: map[string]string{"ports": port, "timeout_ms": "500"}})
	if err != nil {
		t.Fatalf("T1046 run: %v", err)
	}
	if res.ExitCode != 0 || res.TimedOut {
		t.Fatalf("T1046 exit=%d stderr=%s", res.ExitCode, res.Stderr)
	}
	ports, _ := res.Evidence["open_ports"].([]any)
	if len(ports) != 1 || ports[0] != float64(addr.Port) {
		t.Fatalf("T1046 evidence = %v", res.Evidence)
	}

	// T1041 POSTs the synthetic payload.
	res, err = runner.Run(ctx, RunRequest{ActionID: 2, Technique: "T1041", Target: "127.0.0.1",
		Params: map[string]string{"url": srv.URL + "/collect"}})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("T1041 run: %v exit=%d stderr=%s", err, res.ExitCode, res.Stderr)
	}
	if res.Evidence["ok"] != true || !strings.Contains(string(gotBody), "ARTEX-RED-EXFIL") {
		t.Fatalf("T1041 evidence=%v body=%q", res.Evidence, gotBody)
	}

	// T1499.004 sends the bounded burst and reports the status counts.
	res, err = runner.Run(ctx, RunRequest{ActionID: 3, Technique: "T1499.004", Target: "127.0.0.1",
		Params: map[string]string{"url": srv.URL + "/", "requests": "6", "concurrency": "2"}})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("T1499.004 run: %v exit=%d stderr=%s", err, res.ExitCode, res.Stderr)
	}
	if res.Evidence["requests"] != float64(6) || res.Evidence["answered"] != float64(6) {
		t.Fatalf("T1499.004 evidence=%v", res.Evidence)
	}

	// T1071.001 sends the HTTP beacons.
	res, err = runner.Run(ctx, RunRequest{ActionID: 4, Technique: "T1071.001", Target: "127.0.0.1",
		Params: map[string]string{"url": srv.URL + "/beacon", "count": "2", "interval_ms": "0"}})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("T1071.001 run: %v exit=%d stderr=%s", err, res.ExitCode, res.Stderr)
	}
	if res.Evidence["answered"] != float64(2) {
		t.Fatalf("T1071.001 evidence=%v", res.Evidence)
	}

	// Unknown technique is not executable.
	if _, err := runner.Run(ctx, RunRequest{Technique: "T9999", Target: "127.0.0.1"}); !errors.Is(err, ErrNotExecutable) {
		t.Fatalf("unknown technique error = %v, want ErrNotExecutable", err)
	}
}

func TestLocalRunnerSMBNegotiateParsing(t *testing.T) {
	runner := NewLocalRunner()
	requirePython(t, runner)

	// Fake SMB2 server: answers the negotiate request with SecurityMode=0x3
	// (signing enabled+required), dialect 0x0300 (3.0), then answers session
	// setup with STATUS_MORE_PROCESSING_REQUIRED and a second session setup
	// with success, and IPC$ tree connect with success.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				smb2Resp := func(cmd uint16, status uint32, treeid uint32, sessionid uint64, body []byte) []byte {
					hdr := make([]byte, 64)
					copy(hdr[0:4], []byte{0xfe, 'S', 'M', 'B'})
					binary.LittleEndian.PutUint16(hdr[4:6], 64)
					binary.LittleEndian.PutUint16(hdr[12:14], cmd)
					binary.LittleEndian.PutUint32(hdr[8:12], status)
					binary.LittleEndian.PutUint32(hdr[36:40], treeid)
					binary.LittleEndian.PutUint64(hdr[40:48], sessionid)
					pkt := append(hdr, body...)
					frame := make([]byte, 4+len(pkt))
					frame[0] = 0
					frame[1] = byte(len(pkt) >> 16)
					frame[2] = byte(len(pkt) >> 8)
					frame[3] = byte(len(pkt))
					copy(frame[4:], pkt)
					return frame
				}
				for {
					hdr := make([]byte, 4)
					if _, err := io.ReadFull(c, hdr); err != nil {
						return
					}
					ln := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
					req := make([]byte, ln)
					if _, err := io.ReadFull(c, req); err != nil {
						return
					}
					if len(req) < 64 {
						return
					}
					cmd := binary.LittleEndian.Uint16(req[12:14])
					switch cmd {
					case 0x0000: // negotiate
						body := make([]byte, 64)
						binary.LittleEndian.PutUint16(body[0:2], 65)   // StructureSize
						binary.LittleEndian.PutUint16(body[2:4], 0x03) // SecurityMode: enabled|required
						binary.LittleEndian.PutUint16(body[4:6], 0x0300)
						_, _ = c.Write(smb2Resp(0x0000, 0, 0, 0, body))
					case 0x0001: // session setup
						body := make([]byte, 8)
						binary.LittleEndian.PutUint16(body[0:2], 9)
						if binary.LittleEndian.Uint64(req[40:48]) == 0 {
							_, _ = c.Write(smb2Resp(0x0001, 0xC0000016, 0, 0x1122, body))
						} else {
							_, _ = c.Write(smb2Resp(0x0001, 0, 0, 0x1122, body))
						}
					case 0x0003: // tree connect
						body := make([]byte, 16)
						binary.LittleEndian.PutUint16(body[0:2], 16)
						_, _ = c.Write(smb2Resp(0x0003, 0, 0x77, 0x1122, body))
					}
				}
			}(conn)
		}
	}()

	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	res, err := runner.Run(context.Background(), RunRequest{ActionID: 9, Technique: "T1135", Target: "127.0.0.1",
		Params: map[string]string{"port": port}})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("T1135 run: %v exit=%d stderr=%s", err, res.ExitCode, res.Stderr)
	}
	smb, _ := res.Evidence["smb"].(map[string]any)
	if smb == nil {
		t.Fatalf("T1135 evidence = %v", res.Evidence)
	}
	if smb["security_mode"] != "0x3" || smb["signing_required"] != true || smb["dialect_name"] != "3.0" {
		t.Fatalf("smb evidence = %v", smb)
	}
	if smb["null_session"] != true || smb["ipc_share"] != true {
		t.Fatalf("smb session evidence = %v", smb)
	}
}

func TestLocalRunnerRDPNegotiationParsing(t *testing.T) {
	runner := NewLocalRunner()
	requirePython(t, runner)

	// Fake RDP server: RDP_NEG_RSP selects HYBRID_EX (8) when the client offers
	// RDP|SSL|HYBRID, and Standard RDP (0) when the client offers RDP only.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 64)
				n, _ := c.Read(buf)
				if n < 4 {
					return
				}
				req := binary.LittleEndian.Uint32(buf[n-4 : n])
				sel := uint32(0)
				if req&0x02 != 0 { // HYBRID offered
					sel = 8
				}
				resp := []byte{0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08, 0x00}
				resp = binary.LittleEndian.AppendUint32(resp, sel)
				_, _ = c.Write(resp)
			}(conn)
		}
	}()

	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	res, err := runner.Run(context.Background(), RunRequest{ActionID: 11, Technique: "T1082", Target: "127.0.0.1",
		Params: map[string]string{"ports": port, "rdp": "1"}})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("T1082 run: %v exit=%d stderr=%s", err, res.ExitCode, res.Stderr)
	}
	services, _ := res.Evidence["services"].(map[string]any)
	svc, _ := services[port].(map[string]any)
	rdp, _ := svc["rdp"].(map[string]any)
	if rdp == nil {
		t.Fatalf("T1082 evidence = %v", res.Evidence)
	}
	if rdp["negotiated"] != true || rdp["selected_protocol"] != float64(8) || rdp["nla"] != "optional" {
		t.Fatalf("rdp evidence = %v", rdp)
	}
	only, _ := rdp["rdp_only"].(map[string]any)
	if only["selected_protocol"] != float64(0) {
		t.Fatalf("rdp_only evidence = %v", only)
	}
}

func TestURLHostRejectsBadPort(t *testing.T) {
	if _, err := URLHost("http://198.51.100.10:99999/x"); err == nil {
		t.Fatal("port 99999 accepted")
	}
	if _, err := URLHost("http://198.51.100.10:0/x"); err == nil {
		t.Fatal("port 0 accepted")
	}
	if host, err := URLHost("http://198.51.100.10:8080/x"); err != nil || host != "198.51.100.10" {
		t.Fatalf("valid URL refused: %q %v", host, err)
	}
}

func TestLocalRunnerSSHInputValidation(t *testing.T) {
	runner := NewLocalRunner()
	requirePython(t, runner)

	// A username starting with '-' must not reach OpenSSH as an option (it used
	// to allow -oProxyCommand local command execution).
	res, err := runner.Run(context.Background(), RunRequest{ActionID: 21, Technique: "T1078", Target: "127.0.0.1",
		Params: map[string]string{"username": "-oProxyCommand=echo PWNED", "password": "x", "port": "22"}})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("T1078 run: %v exit=%d stderr=%s", err, res.ExitCode, res.Stderr)
	}
	if res.Evidence["authenticated"] != false || !strings.Contains(fmt.Sprint(res.Evidence["error"]), "invalid username") {
		t.Fatalf("T1078 evidence = %v", res.Evidence)
	}
	// A command starting with '-' must not reach OpenSSH as an option either
	// (T1021.004 is the technique that takes a command; T1078 runs a fixed id).
	res, err = runner.Run(context.Background(), RunRequest{ActionID: 23, Technique: "T1021.004", Target: "127.0.0.1",
		Params: map[string]string{"username": "op", "password": "x", "port": "22", "command": "-oProxyCommand=echo PWNED"}})
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("T1021.004 command run: %v exit=%d stderr=%s", err, res.ExitCode, res.Stderr)
	}
	if res.Evidence["ok"] != false || !strings.Contains(fmt.Sprint(res.Evidence["error"]), "invalid command") {
		t.Fatalf("T1021.004 command evidence = %v", res.Evidence)
	}
	// A '..' segment in a /tmp destination must be refused before any SSH call.
	res, err = runner.Run(context.Background(), RunRequest{ActionID: 22, Technique: "T1570", Target: "127.0.0.1",
		Params: map[string]string{"username": "op", "password": "x", "dest_path": "/tmp/../etc/passwd"}})
	if err != nil {
		t.Fatalf("T1570 run: %v", err)
	}
	if res.ExitCode != 2 || !strings.Contains(fmt.Sprint(res.Evidence["error"]), "/tmp") {
		t.Fatalf("T1570 traversal: exit=%d evidence=%v", res.ExitCode, res.Evidence)
	}
}

func TestNetprobeLibraryIsShared(t *testing.T) {
	shared, err := SharedProbeLibrarySource()
	if err != nil {
		t.Fatalf("embedded netprobe: %v", err)
	}
	skillCopy, err := os.ReadFile(filepath.Join("..", "skills", "network-assessment", "scripts", "netprobe.py"))
	if err != nil {
		t.Fatalf("skill netprobe copy: %v", err)
	}
	if !bytes.Equal([]byte(shared), skillCopy) {
		t.Fatal("redteam/scripts/netprobe.py and skills/network-assessment/scripts/netprobe.py differ; copy the file")
	}
}

func TestScriptTimeoutIsBounded(t *testing.T) {
	tech := Technique{ID: "T0000", TimeoutSecond: 1000}
	if tech.Timeout() != 300*time.Second {
		t.Fatalf("Timeout() = %v, want 300s cap", tech.Timeout())
	}
}

// TestNetprobeSSHExecRequiresSSHPassWithPassword proves the fix for the silent
// password-drop bug (Author: Suhail Akhtar): when a password is supplied but
// sshpass is not installed, ssh_exec must report tool_missing instead of
// falling back to `ssh -o BatchMode=yes`, which ignores the password and makes
// valid credentials look like an authentication failure. It drives the real
// embedded netprobe.py with ssh_tools and subprocess.run stubbed, so it needs
// no network and no real ssh client.
func TestNetprobeSSHExecRequiresSSHPassWithPassword(t *testing.T) {
	runner := NewLocalRunner()
	requirePython(t, runner)
	python, err := runner.interpreter()
	if err != nil {
		t.Skipf("python interpreter not available: %v", err)
	}
	lib, err := SharedProbeLibrarySource()
	if err != nil {
		t.Fatalf("embedded netprobe: %v", err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "netprobe.py"), []byte(lib), 0o600); err != nil {
		t.Fatalf("write netprobe: %v", err)
	}
	// The harness stubs ssh_tools() to control which tools "exist" and
	// subprocess.run() to record the argv and return success, so we can assert
	// which authentication path ssh_exec took without touching the network.
	harness := `
import json
import netprobe as np

class _Proc:
    def __init__(self, argv):
        self.argv = argv
        self.returncode = 0
        self.stdout = "ok"
        self.stderr = ""

captured = {}
def fake_run(argv, **kw):
    captured["argv"] = list(argv)
    return _Proc(argv)
np.subprocess.run = fake_run

def tools(ssh, sshpass):
    return (ssh, sshpass, "/usr/bin/scp")

out = {}
# 1. password + no sshpass -> tool_missing, no subprocess call.
captured.clear()
np.ssh_tools = lambda: tools("/usr/bin/ssh", None)
r = np.ssh_exec("h", 22, "op", "secret", "id")
out["pw_no_sshpass"] = {"r": r, "ran": "argv" in captured}
# 2. password + sshpass -> uses sshpass with the password.
captured.clear()
np.ssh_tools = lambda: tools("/usr/bin/ssh", "/usr/bin/sshpass")
r = np.ssh_exec("h", 22, "op", "secret", "id")
out["pw_sshpass"] = {"r": r, "argv": captured.get("argv")}
# 3. no password + no sshpass -> keyless BatchMode path still works.
captured.clear()
np.ssh_tools = lambda: tools("/usr/bin/ssh", None)
r = np.ssh_exec("h", 22, "op", "", "id")
out["no_pw"] = {"r": r, "argv": captured.get("argv")}
print(json.dumps(out))
`
	harnessPath := filepath.Join(dir, "harness.py")
	if err := os.WriteFile(harnessPath, []byte(harness), 0o600); err != nil {
		t.Fatalf("write harness: %v", err)
	}
	cmd := exec.CommandContext(context.Background(), python, harnessPath)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("harness run: %v\nstderr=%s", err, stderr.String())
	}
	var out struct {
		PwNoSSHPass struct {
			R   map[string]any `json:"r"`
			Ran bool           `json:"ran"`
		} `json:"pw_no_sshpass"`
		PwSSHPass struct {
			R    map[string]any `json:"r"`
			Argv []string       `json:"argv"`
		} `json:"pw_sshpass"`
		NoPw struct {
			R    map[string]any `json:"r"`
			Argv []string       `json:"argv"`
		} `json:"no_pw"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
		t.Fatalf("decode harness output: %v\nstdout=%s", err, stdout.String())
	}

	// 1. password + no sshpass -> tool_missing, and no ssh subprocess ran.
	if out.PwNoSSHPass.R["tool_missing"] != true || out.PwNoSSHPass.R["ok"] != false {
		t.Fatalf("password without sshpass: want tool_missing+ok=false, got %v", out.PwNoSSHPass.R)
	}
	if out.PwNoSSHPass.Ran {
		t.Fatalf("password without sshpass must not spawn ssh (would drop the password)")
	}
	// 2. password + sshpass -> argv begins with sshpass -p <password>.
	a := out.PwSSHPass.Argv
	if len(a) < 3 || a[0] != "/usr/bin/sshpass" || a[1] != "-p" || a[2] != "secret" {
		t.Fatalf("password with sshpass: argv = %v, want sshpass -p secret ...", a)
	}
	// 3. no password -> keyless BatchMode path, never invokes sshpass.
	b := out.NoPw.Argv
	if len(b) == 0 || b[0] != "/usr/bin/ssh" {
		t.Fatalf("no password: argv = %v, want ssh ... (keyless)", b)
	}
	if !containsArg(b, "BatchMode=yes") {
		t.Fatalf("no password: expected BatchMode=yes, got %v", b)
	}
	for _, arg := range b {
		if arg == "/usr/bin/sshpass" {
			t.Fatalf("no password must not use sshpass, got %v", b)
		}
	}
}

func containsArg(argv []string, want string) bool {
	for _, a := range argv {
		if a == want {
			return true
		}
	}
	return false
}
