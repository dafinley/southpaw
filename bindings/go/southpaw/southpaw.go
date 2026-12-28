package southpaw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
)

type Mode string

const (
	ModeWarn     Mode = "warn"
	ModeFail     Mode = "fail"
	ModeDegraded Mode = "degraded"
)

type Status string

const (
	StatusPass     Status = "pass"
	StatusWarn     Status = "warn"
	StatusFail     Status = "fail"
	StatusDegraded Status = "degraded"
)

type Finding struct {
	ID       string            `json:"id"`
	Section  string            `json:"section"`
	Message  string            `json:"message"`
	Severity string            `json:"severity"`
	Score    uint32            `json:"score"`
	Details  map[string]string `json:"details,omitempty"`
}

type Report struct {
	Status        Status            `json:"status"`
	Checks        map[string]string `json:"checks"`
	RiskTotal     uint32            `json:"risk_total"`
	WarnThreshold uint32            `json:"warn_threshold"`
	FailThreshold uint32            `json:"fail_threshold"`
	Findings      []Finding         `json:"findings"`
	Identity      map[string]any    `json:"identity"`
	Filesystem    map[string]any    `json:"filesystem"`
	Sandbox       map[string]any    `json:"sandbox"`
	Network       map[string]any    `json:"network"`
}

type Options struct {
	PolicyFile string
	Mode       Mode
	Binary     string
	ExtraArgs  []string
}

type CommandError struct {
	ExitCode int
	Stdout   string
	Stderr   string
	Err      error
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("southpaw command error (exit=%d): %v", e.ExitCode, e.Err)
}

func (e *CommandError) Unwrap() error {
	return e.Err
}

func Check(ctx context.Context, opts Options) (Report, error) {
	report := Report{}

	bin := opts.Binary
	if bin == "" {
		bin = "southpaw"
	}

	args := []string{"check", "--format", "json"}
	if opts.PolicyFile != "" {
		args = append(args, "--policy", opts.PolicyFile)
	}
	if opts.Mode != "" {
		args = append(args, "--mode", string(opts.Mode))
	}
	args = append(args, opts.ExtraArgs...)
	for _, arg := range args {
		if arg == "--exec" {
			return report, errors.New("southpaw Check does not accept --exec")
		}
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	if err != nil && ctx.Err() != nil {
		return report, &CommandError{ExitCode: -1, Stdout: stdout.String(), Stderr: stderr.String(), Err: ctx.Err()}
	}
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return report, &CommandError{
				ExitCode: -1,
				Stdout:   stdout.String(),
				Stderr:   stderr.String(),
				Err:      err,
			}
		}
	}

	// southpaw returns JSON for pass/warn/fail (0/1/2); treat these as successful report retrieval.
	if exitCode != 0 && exitCode != 1 && exitCode != 2 {
		return report, &CommandError{
			ExitCode: exitCode,
			Stdout:   stdout.String(),
			Stderr:   stderr.String(),
			Err:      err,
		}
	}

	report, err = decodeReport(stdout.Bytes(), exitCode)
	if err != nil {
		return Report{}, &CommandError{
			ExitCode: exitCode, Stdout: stdout.String(), Stderr: stderr.String(),
			Err: fmt.Errorf("decode southpaw JSON output: %w", err),
		}
	}

	return report, nil
}

func decodeReport(data []byte, exitCode int) (Report, error) {
	// Pointers distinguish absent or null counters from a valid zero risk score.
	var wire struct {
		Report
		RiskTotal     *uint32 `json:"risk_total"`
		WarnThreshold *uint32 `json:"warn_threshold"`
		FailThreshold *uint32 `json:"fail_threshold"`
		Findings      []struct {
			Finding
			Score *uint32 `json:"score"`
		} `json:"findings"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return Report{}, err
	}
	report := wire.Report
	want, known := map[Status]int{StatusPass: 0, StatusWarn: 1, StatusDegraded: 1, StatusFail: 2}[report.Status]
	if !known || want != exitCode {
		return Report{}, fmt.Errorf("invalid status %q for exit %d", report.Status, exitCode)
	}
	if wire.RiskTotal == nil || wire.WarnThreshold == nil || wire.FailThreshold == nil ||
		wire.Findings == nil || len(report.Checks) == 0 || report.Identity == nil ||
		report.Filesystem == nil || report.Sandbox == nil || report.Network == nil {
		return Report{}, errors.New("incomplete southpaw report")
	}
	report.RiskTotal, report.WarnThreshold, report.FailThreshold = *wire.RiskTotal, *wire.WarnThreshold, *wire.FailThreshold
	if report.WarnThreshold == 0 || report.WarnThreshold > report.FailThreshold ||
		(report.Status == StatusPass && report.RiskTotal >= report.WarnThreshold) {
		return Report{}, errors.New("invalid report thresholds")
	}
	for id, outcome := range report.Checks {
		if id == "" || (outcome != "pass" && outcome != "fail" && outcome != "unknown") ||
			(report.Status == StatusPass && outcome != "pass") {
			return Report{}, fmt.Errorf("invalid check %q", id)
		}
	}
	report.Findings = make([]Finding, 0, len(wire.Findings))
	for _, finding := range wire.Findings {
		if finding.Score == nil || finding.ID == "" || finding.Section == "" || finding.Message == "" ||
			(finding.Severity != "info" && finding.Severity != "warn" && finding.Severity != "fail") ||
			(report.Status == StatusPass && finding.Severity != "info") {
			return Report{}, errors.New("invalid finding")
		}
		finding.Finding.Score = *finding.Score
		report.Findings = append(report.Findings, finding.Finding)
	}
	return report, nil
}

func Require(ctx context.Context, opts Options) (Report, error) {
	report, err := Check(ctx, opts)
	if err != nil {
		return report, err
	}
	if report.Status == StatusFail {
		return report, fmt.Errorf("southpaw failed startup checks")
	}
	return report, nil
}
