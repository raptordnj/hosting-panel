package ops

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCronToOnCalendar_ValidExpressions(t *testing.T) {
	tests := []struct {
		expr string
		want string
	}{
		{"*/5 * * * *", "*-*-* *:0/5:00"},
		{"0 2 * * *", "*-*-* 02:00:00"},
		{"15 14 1 * *", "*-*-01 14:15:00"},
		{"0 9 * * 1-5", "Mon..Fri *-*-* 09:00:00"},
		{"0 0 * * 0", "Sun *-*-* 00:00:00"},
		{"0 0 * * 7", "Sun *-*-* 00:00:00"},
		{"*/15 9-17 * * MON,WED,FRI", "Mon,Wed,Fri *-*-* 09..17:0/15:00"},
		{"30 3 1 JAN,JUL *", "*-01,07-01 03:30:00"},
		{"0,30 */2 * * *", "*-*-* 0/2:00,30:00"},
		{"5 4 1-15/2 * *", "*-*-01..15/2 04:05:00"},
		{"@daily", "*-*-* 00:00:00"},
		{"@midnight", "*-*-* 00:00:00"},
		{"@hourly", "*-*-* *:00:00"},
		{"@weekly", "Sun *-*-* 00:00:00"},
		{"@monthly", "*-*-01 00:00:00"},
		{"@yearly", "*-01-01 00:00:00"},
		{"@annually", "*-01-01 00:00:00"},
		{"@minutely", "*-*-* *:*:00"},
		{"daily", "daily"},
		{"hourly", "hourly"},
		{"*-*-* 03:30:00", "*-*-* 03:30:00"},
		{"Mon..Fri *-*-* 08:00:00 UTC", "Mon..Fri *-*-* 08:00:00 UTC"},
		{"calendar:Sat *-*-01..07 18:00:00", "Sat *-*-01..07 18:00:00"},
	}

	for _, tc := range tests {
		t.Run(tc.expr, func(t *testing.T) {
			got, err := CronToOnCalendar(tc.expr)
			if err != nil {
				t.Fatalf("CronToOnCalendar(%q) unexpected error: %v", tc.expr, err)
			}
			if got != tc.want {
				t.Fatalf("CronToOnCalendar(%q) = %q, want %q", tc.expr, got, tc.want)
			}
		})
	}
}

func TestCronToOnCalendar_RejectsInvalidAndInjections(t *testing.T) {
	bad := []string{
		"",
		"   ",
		"* * *",
		"60 * * * *",
		"* 24 * * *",
		"* * 0 * *",
		"* * 32 * *",
		"* * * 13 *",
		"* * * * 8",
		"*/0 * * * *",
		"10-5 * * * *",
		"1,,2 * * * *",
		"0 2 * * *\nExecStart=/bin/sh -c id",
		"0 2 * * * ; rm -rf /",
		"calendar:*-*-* 00:00:00; id",
		"calendar:not-a-valid-spec-with-five a b c d e",
		"*-*-* :00",
	}

	for _, expr := range bad {
		if got, err := CronToOnCalendar(expr); err == nil {
			t.Fatalf("CronToOnCalendar(%q) succeeded with %q, expected error", expr, got)
		}
	}
}

func TestCronManager_RenderHardenedUnitsAndRejectShell(t *testing.T) {
	mgr := NewCronManager(t.TempDir(), &mockRunner{})

	spec := CronJobSpec{
		AppID:            "shop-prod",
		ShortID:          "shop_prod",
		JobID:            "cleanup",
		Schedule:         "*/5 * * * *",
		WorkingDirectory: "/srv/apps/shop-prod/current",
		EnvironmentFile:  "/srv/apps/shop-prod/shared/.env",
		ExecStart:        []string{"/opt/runtimes/php/8.3/bin/php", "artisan", "schedule:run"},
		MemoryMax:        "512M",
		TimeoutStartSec:  120,
		ReadWritePaths:   []string{"/srv/apps/shop-prod/shared/storage"},
	}

	svc, tmr, err := mgr.RenderCronUnits(spec)
	if err != nil {
		t.Fatalf("RenderCronUnits: %v", err)
	}

	requiredSvc := []string{
		"Type=oneshot",
		"User=app_shop_prod",
		"Group=app_shop_prod",
		"ProtectSystem=strict",
		"NoNewPrivileges=true",
		"PrivateTmp=true",
		"MemoryMax=512M",
		"TimeoutStartSec=120",
		"CapabilityBoundingSet=",
		"ExecStart=/opt/runtimes/php/8.3/bin/php artisan schedule:run",
		"ReadWritePaths=/srv/apps/shop-prod/shared/storage",
	}
	for _, line := range requiredSvc {
		if !strings.Contains(svc, line) {
			t.Fatalf("service unit missing %q:\n%s", line, svc)
		}
	}

	requiredTmr := []string{
		"OnCalendar=*-*-* *:0/5:00",
		"Persistent=true",
		"Unit=app-shop-prod-cron-cleanup.service",
		"WantedBy=timers.target",
	}
	for _, line := range requiredTmr {
		if !strings.Contains(tmr, line) {
			t.Fatalf("timer unit missing %q:\n%s", line, tmr)
		}
	}

	// Shell binaries MUST be rejected.
	for _, shellBin := range []string{"/bin/sh", "/bin/bash", "/usr/bin/dash", "/usr/bin/zsh", "/bin/ash"} {
		bad := spec
		bad.ExecStart = []string{shellBin, "-c", "echo pwned"}
		_, _, err := mgr.RenderCronUnits(bad)
		if !errors.Is(err, ErrShellForbidden) {
			t.Fatalf("expected ErrShellForbidden for %q, got %v", shellBin, err)
		}
	}

	// Relative binary path MUST be rejected.
	relSpec := spec
	relSpec.ExecStart = []string{"php", "artisan"}
	if _, _, err := mgr.RenderCronUnits(relSpec); !errors.Is(err, ErrInvalidCronSpec) {
		t.Fatalf("expected ErrInvalidCronSpec for relative binary, got %v", err)
	}
}

func TestCronManager_ApplyRemoveAndRunNow(t *testing.T) {
	unitDir := t.TempDir()
	runner := &mockRunner{
		handler: func(ctx context.Context, spec CommandSpec) (CommandResult, error) {
			if spec.Binary == "journalctl" {
				return CommandResult{Stdout: "2026-12-30T10:00:00+0000 host php: job completed ok\n"}, nil
			}
			return CommandResult{}, nil
		},
	}

	mgr := NewCronManager(unitDir, runner)
	spec := CronJobSpec{
		AppID:            "blog01",
		JobID:            "backup_db",
		Schedule:         "@daily",
		WorkingDirectory: "/srv/apps/blog01/current",
		ExecStart:        []string{"/usr/bin/python3", "manage.py", "clearsessions"},
	}

	if err := mgr.ApplyCronUnit(context.Background(), spec); err != nil {
		t.Fatalf("ApplyCronUnit: %v", err)
	}

	svcPath := filepath.Join(unitDir, "app-blog01-cron-backup_db.service")
	tmrPath := filepath.Join(unitDir, "app-blog01-cron-backup_db.timer")
	if _, err := os.Stat(svcPath); err != nil {
		t.Fatalf("expected service file at %s: %v", svcPath, err)
	}
	if _, err := os.Stat(tmrPath); err != nil {
		t.Fatalf("expected timer file at %s: %v", tmrPath, err)
	}

	if len(runner.calls) != 2 {
		t.Fatalf("expected 2 systemctl calls on Apply, got %d", len(runner.calls))
	}
	if strings.Join(runner.calls[0].Spec.Args, " ") != "daemon-reload" {
		t.Fatalf("call 0 = %v, want daemon-reload", runner.calls[0].Spec.Args)
	}
	if strings.Join(runner.calls[1].Spec.Args, " ") != "enable --now -- app-blog01-cron-backup_db.timer" {
		t.Fatalf("call 1 = %v", runner.calls[1].Spec.Args)
	}

	// RunCronNow
	runRes, err := mgr.RunCronNow(context.Background(), "blog01", "backup_db")
	if err != nil {
		t.Fatalf("RunCronNow: %v", err)
	}
	if !runRes.Succeeded || runRes.UnitName != "app-blog01-cron-backup_db.service" {
		t.Fatalf("unexpected RunCronNow result: %+v", runRes)
	}
	if !strings.Contains(runRes.Output, "job completed ok") {
		t.Fatalf("expected journal output, got %q", runRes.Output)
	}

	// RemoveCronUnit
	if err := mgr.RemoveCronUnit(context.Background(), "blog01", "backup_db"); err != nil {
		t.Fatalf("RemoveCronUnit: %v", err)
	}
	if _, err := os.Stat(svcPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("service file should be removed, got %v", err)
	}
	if _, err := os.Stat(tmrPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("timer file should be removed, got %v", err)
	}
}

func TestCronManager_RunCronNow_CapturesJournalOnFailure(t *testing.T) {
	runner := &mockRunner{
		handler: func(ctx context.Context, spec CommandSpec) (CommandResult, error) {
			if spec.Binary == "systemctl" {
				return CommandResult{}, &CommandError{Binary: "systemctl", ExitCode: 1, Stderr: "Job failed"}
			}
			if spec.Binary == "journalctl" {
				return CommandResult{Stdout: "ERROR: connection refused\n"}, nil
			}
			return CommandResult{}, nil
		},
	}

	mgr := NewCronManager(t.TempDir(), runner)
	res, err := mgr.RunCronNow(context.Background(), "app01", "sync")
	if err == nil {
		t.Fatalf("expected error from RunCronNow")
	}
	if res.Succeeded {
		t.Fatalf("expected Succeeded=false")
	}
	if !strings.Contains(res.Output, "connection refused") {
		t.Fatalf("expected failure journal output to be captured, got %q", res.Output)
	}
}
