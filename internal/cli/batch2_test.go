package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/safegrd/cli/pkg/model"
)

func TestTrySurfaceAcceptsDirectory(t *testing.T) {
	dir := t.TempDir()
	uploads := filepath.Join(dir, "uploads")
	if err := os.MkdirAll(uploads, 0o755); err != nil {
		t.Fatal(err)
	}
	s, err := trySurface(uploads)
	if err != nil {
		t.Fatalf("trySurface(%q): %v", uploads, err)
	}
	if s.Type != string(model.SurfaceTypeFiles) {
		t.Errorf("type = %q, want %q", s.Type, model.SurfaceTypeFiles)
	}
	if len(s.Roots) != 1 || s.Roots[0] != uploads {
		t.Errorf("roots = %v, want [%s]", s.Roots, uploads)
	}
	if s.ID != "uploads" {
		t.Errorf("id = %q, want uploads", s.ID)
	}

	// A missing path without a scheme or '=' must be refused clearly.
	missing := filepath.Join(dir, "does-not-exist")
	if _, err := trySurface(missing); err == nil {
		t.Fatalf("trySurface(%q) succeeded, want refusal", missing)
	} else if !strings.Contains(err.Error(), "neither a database URL nor a directory") {
		t.Errorf("missing path error = %q, want 'neither a database URL nor a directory'", err.Error())
	}
}

func TestResolveSecretRefPasswordOnlyOnConnectionFlags(t *testing.T) {
	noWarn := []struct {
		flag, val string
	}{
		{"sandbox-target", "postgres://localhost/db"},
		{"sandbox-target", "postgres://user@localhost:5432/db"},
		{"target", "/var/restore/uploads"},
		{"database-url", "sqlite:///srv/app/app.db"},
		{"database-url", "host=localhost user=app dbname=mydb"},
		{"target-url", "postgres://localhost:5432/app"},
	}
	for _, tc := range noWarn {
		stderr := captureStderr(t, func() {
			got, err := ResolveSecretRef(tc.flag, tc.val)
			if err != nil {
				t.Errorf("ResolveSecretRef(%q, %q): %v", tc.flag, tc.val, err)
			}
			if got != tc.val {
				t.Errorf("ResolveSecretRef(%q, %q) = %q", tc.flag, tc.val, got)
			}
		})
		if stderr != "" {
			t.Errorf("ResolveSecretRef(%q, %q) warned unnecessarily: %q", tc.flag, tc.val, stderr)
		}
	}

	mustWarn := []struct {
		flag, val string
	}{
		{"sandbox-target", "postgres://user:secret@localhost:5432/db"},
		{"database-url", "host=localhost user=app password=secret dbname=mydb"},
		{"target", "root:secret@tcp(127.0.0.1:3306)/app"},
		{"token", "sg_pat_rawvalue"},
		{"private-key", "AGE-SECRET-KEY-1EXAMPLE"},
	}
	for _, tc := range mustWarn {
		stderr := captureStderr(t, func() {
			if _, err := ResolveSecretRef(tc.flag, tc.val); err != nil {
				t.Errorf("ResolveSecretRef(%q, %q): %v", tc.flag, tc.val, err)
			}
		})
		if !strings.Contains(stderr, "Warning: the value of --"+tc.flag) {
			t.Errorf("ResolveSecretRef(%q, %q) did not warn on stderr: %q", tc.flag, tc.val, stderr)
		}
	}
}

func TestDeliverSnapshotRecordPrefixesWarning(t *testing.T) {
	meta := &model.SnapshotMetadata{
		SnapshotID: "snap-test-1",
		NodeID:     "node-test-1",
	}
	stderr := captureStderr(t, func() {
		reason, retry := deliverSnapshotRecord(context.Background(), "http://127.0.0.1:1", "sg_tok_test", meta, false)
		if reason == "" || !retry {
			t.Errorf("deliverSnapshotRecord unreachable = (%q, %v), want non-empty reason and retry=true", reason, retry)
		}
	})
	if !strings.HasPrefix(stderr, "Warning: Remote server:") {
		t.Errorf("stderr = %q, want Warning: prefix", stderr)
	}
	if !strings.Contains(stderr, "NOT RECORDED") {
		t.Errorf("stderr = %q, want NOT RECORDED", stderr)
	}
}

func TestLocalhostSubdomainAllowedOverHTTP(t *testing.T) {
	allowed := []string{
		"http://localhost:8080",
		"http://safegrd.localhost:8080",
		"http://a.b.localhost:8080",
		"http://LOCALHOST:8080",
		"http://app.LOCALHOST:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
		"https://example.com",
	}
	for _, u := range allowed {
		if err := refuseInsecurePersonalToken(u); err != nil {
			t.Errorf("refuseInsecurePersonalToken(%q) = %v, want nil", u, err)
		}
	}
	refused := []string{
		"http://notlocalhost:8080",
		"http://localhost.example.com:8080",
		"http://example.com",
	}
	for _, u := range refused {
		if err := refuseInsecurePersonalToken(u); err == nil {
			t.Errorf("refuseInsecurePersonalToken(%q) = nil, want refusal", u)
		}
	}
	if !allLoopback([]string{"db.localhost:5432", "localhost"}) {
		t.Error("allLoopback rejected db.localhost")
	}
	if allLoopback([]string{"db.localhost.example.com:5432"}) {
		t.Error("allLoopback accepted db.localhost.example.com")
	}
}

func TestFormatStorageBytesAndShortDurationMatchConsole(t *testing.T) {
	if got := formatStorageBytes(250 << 30); got != "250 GB" {
		t.Errorf("formatStorageBytes(250 GiB) = %q, want %q", got, "250 GB")
	}
	if got := formatStorageBytes(0); got != "0 B" {
		t.Errorf("formatStorageBytes(0) = %q, want %q", got, "0 B")
	}
	if got := formatStorageBytes(1536); got != "1.5 KB" {
		t.Errorf("formatStorageBytes(1536) = %q, want %q", got, "1.5 KB")
	}

	cases := []struct {
		d    time.Duration
		want string
	}{
		{532 * time.Millisecond, "532ms"},
		{7400 * time.Millisecond, "7.4s"},
		{3600 * time.Millisecond, "3.6s"},
		{65 * time.Second, "1m 5s"},
	}
	for _, tc := range cases {
		if got := shortDuration(tc.d); got != tc.want {
			t.Errorf("shortDuration(%v) = %q, want %q", tc.d, got, tc.want)
		}
	}

	ctx, tally := withRestoreTally(context.Background())
	tally.started = time.Now().Add(-2500 * time.Millisecond)
	elapsed := noteRestoreElapsed(ctx, time.Now())
	if elapsed < 2*time.Second || tally.durationMs < 2000 {
		t.Errorf("noteRestoreElapsed = %v (tally %dms), want >= 2s from tally.started", elapsed, tally.durationMs)
	}
}

func TestNoKeyErrorReportsPathAndEnvVar(t *testing.T) {
	missing := noKeyError("restore", "/etc/safegrd/keys/custom.key", fs.ErrNotExist)
	for _, want := range []string{"/etc/safegrd/keys/custom.key", "missing", "SAFEGRD_PRIVATE_KEY"} {
		if !strings.Contains(missing.Error(), want) {
			t.Errorf("missing key error %q lacks %q", missing.Error(), want)
		}
	}

	corrupt := noKeyError("verify", "/etc/safegrd/keys/custom.key", errors.New("bad age header"))
	for _, want := range []string{"bad age header", "SAFEGRD_PRIVATE_KEY"} {
		if !strings.Contains(corrupt.Error(), want) {
			t.Errorf("corrupt key error %q lacks %q", corrupt.Error(), want)
		}
	}
}
