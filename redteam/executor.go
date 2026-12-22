package redteam

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Author: Suhail Akhtar — Enhancement: Red execution layer (runs an approved
// technique's embedded script and captures its structured evidence).

// ErrNotExecutable means the technique has no executor script in the catalog.
var ErrNotExecutable = errors.New("technique is not executable")

// Execution limits.
const (
	// ResultPrefix marks the structured evidence line in a script's stdout.
	ResultPrefix = "RED_RESULT: "
	// MaxOutputBytes bounds the captured stdout/stderr stored with an action.
	MaxOutputBytes = 16384
	// MaxStderrBytes bounds the captured stderr stored with an action.
	MaxStderrBytes = 4096
)

// RunRequest is one script execution: a technique (or its cleanup) against one
// in-scope target with resolved parameters.
type RunRequest struct {
	ActionID  int64
	Technique string
	Target    string
	Params    map[string]string
	Cleanup   bool
	Timeout   time.Duration
	// ScopedHosts, when set, is the pre-vetted host list a fan-out technique
	// (T1018 subnet sweep) must sweep. Author: Suhail Akhtar — the caller
	// expands any CIDR and re-validates every host against the rules of
	// engagement in Go (redteam.RoE.ExpandScopedHosts); the script receives only
	// these already-authorized hosts via RED_HOSTS and never decides scope.
	ScopedHosts []string
}

// RunResult is what a Runner captured from one script execution.
type RunResult struct {
	Output   string         // stdout without the evidence line, bounded
	Stderr   string         // stderr, bounded
	Evidence map[string]any // parsed RED_RESULT line, when present
	ExitCode int
	TimedOut bool
	Duration time.Duration
}

// Runner executes a technique script. Production uses LocalRunner; tests inject
// a fake runner.
type Runner interface {
	Run(ctx context.Context, req RunRequest) (RunResult, error)
}

// LocalRunner runs the embedded Python scripts with a local Python 3
// interpreter. The scripts use only the standard library.
type LocalRunner struct {
	// Python lists candidate interpreter paths, tried in order. Empty means:
	// $RED_PYTHON, then /usr/bin/python3, python3, python.
	Python []string
	// ScriptsDir, when set, reads scripts from this directory instead of the
	// embedded copies (used by tests).
	ScriptsDir string
}

// NewLocalRunner returns a LocalRunner with default interpreter detection.
func NewLocalRunner() *LocalRunner {
	return &LocalRunner{}
}

func (r *LocalRunner) interpreter() (string, error) {
	candidates := r.Python
	if len(candidates) == 0 {
		if p := strings.TrimSpace(os.Getenv("RED_PYTHON")); p != "" {
			candidates = []string{p}
		}
	}
	if len(candidates) == 0 {
		candidates = []string{"/usr/bin/python3", "python3", "python"}
	}
	for _, cand := range candidates {
		if p, err := exec.LookPath(cand); err == nil {
			return p, nil
		}
	}
	return "", errors.New("no Python 3 interpreter found for Red technique scripts (set RED_PYTHON)")
}

func (r *LocalRunner) scriptSource(id string, cleanup bool) (string, error) {
	if r.ScriptsDir != "" {
		raw, err := os.ReadFile(filepath.Join(r.ScriptsDir, filepath.Base(techniqueScriptPath(id, cleanup))))
		if err != nil {
			if cleanup {
				return "", fmt.Errorf("technique %s has no cleanup script", id)
			}
			return "", fmt.Errorf("technique %s has no executor script in the catalog", id)
		}
		return string(raw), nil
	}
	return ReadTechniqueScript(id, cleanup)
}

// Run materialises the shared probe library and the technique script in a
// temporary directory, runs it with a bounded timeout and parses its evidence.
func (r *LocalRunner) Run(ctx context.Context, req RunRequest) (RunResult, error) {
	start := time.Now()
	tech, ok := LookupTechnique(req.Technique)
	if !ok && !req.Cleanup {
		return RunResult{ExitCode: -1}, fmt.Errorf("%w: ATT&CK technique %q is not in the executor catalog", ErrNotExecutable, req.Technique)
	}
	script, err := r.scriptSource(req.Technique, req.Cleanup)
	if err != nil {
		if req.Cleanup {
			return RunResult{ExitCode: -1}, err
		}
		return RunResult{ExitCode: -1}, fmt.Errorf("%w: %v", ErrNotExecutable, err)
	}
	lib, err := SharedProbeLibrarySource()
	if err != nil {
		return RunResult{ExitCode: -1}, err
	}
	python, err := r.interpreter()
	if err != nil {
		return RunResult{ExitCode: -1}, err
	}

	dir, err := os.MkdirTemp("", "artex-red-run-")
	if err != nil {
		return RunResult{ExitCode: -1}, err
	}
	defer os.RemoveAll(dir)
	scriptName := filepath.Base(techniqueScriptPath(req.Technique, req.Cleanup))
	if err := os.WriteFile(filepath.Join(dir, "netprobe.py"), []byte(lib), 0o600); err != nil {
		return RunResult{ExitCode: -1}, err
	}
	scriptPath := filepath.Join(dir, scriptName)
	if err := os.WriteFile(scriptPath, []byte(script), 0o600); err != nil {
		return RunResult{ExitCode: -1}, err
	}

	params := req.Params
	if params == nil {
		params = map[string]string{}
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return RunResult{ExitCode: -1}, err
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = tech.Timeout()
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, python, scriptPath)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"RED_TARGET="+req.Target,
		"RED_PARAMS="+string(paramsJSON),
		"RED_ACTION_ID="+strconv.FormatInt(req.ActionID, 10),
		"PYTHONIOENCODING=utf-8",
		"PYTHONDONTWRITEBYTECODE=1",
	)
	// Author: Suhail Akhtar — fan-out hosts, already expanded and re-validated
	// against the RoE by the caller, are passed newline-separated so the script
	// sweeps only authorized addresses.
	if len(req.ScopedHosts) > 0 {
		cmd.Env = append(cmd.Env, "RED_HOSTS="+strings.Join(req.ScopedHosts, "\n"))
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	res := RunResult{Duration: time.Since(start).Round(time.Millisecond)}
	res.ExitCode = 0
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	} else {
		res.ExitCode = -1
	}
	if runCtx.Err() == context.DeadlineExceeded {
		res.TimedOut = true
		res.ExitCode = -1
	}
	if runErr != nil && res.ExitCode == 0 && !res.TimedOut {
		res.ExitCode = -1
	}

	evidence, output := parseEvidence(stdout.String())
	res.Output = truncate(strings.TrimSpace(output), MaxOutputBytes)
	res.Stderr = truncate(strings.TrimSpace(stderr.String()), MaxStderrBytes)
	res.Evidence = evidence
	if res.TimedOut && res.Stderr == "" {
		res.Stderr = fmt.Sprintf("timed out after %s", timeout)
	}
	if runErr != nil && res.ExitCode != 0 && !res.TimedOut && res.Stderr == "" {
		res.Stderr = runErr.Error()
	}
	return res, nil
}

// parseEvidence finds the last RED_RESULT line in stdout, decodes its JSON
// object and returns the remaining stdout as the human output.
func parseEvidence(stdout string) (map[string]any, string) {
	lines := strings.Split(stdout, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimRight(lines[i], "\r")
		if !strings.HasPrefix(line, ResultPrefix) {
			continue
		}
		raw := strings.TrimPrefix(line, ResultPrefix)
		evidence := map[string]any{}
		if err := json.Unmarshal([]byte(raw), &evidence); err != nil {
			continue
		}
		rest := append(append([]string{}, lines[:i]...), lines[i+1:]...)
		return evidence, strings.Join(rest, "\n")
	}
	return nil, stdout
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	const suffix = "…[truncated]"
	if max <= len(suffix) {
		return s[:max]
	}
	return s[:max-len(suffix)] + suffix
}
