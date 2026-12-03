package configreload

import (
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/daimoniac/suppline/internal/config"
)

const baseConfig = `version: 1
sync:
  - source: nginx
    target: registry.local/nginx
    type: repository
`

const withStatement = `version: 1
sync:
  - source: nginx
    target: registry.local/nginx
    type: repository
    vex:
      - id: CVE-1
        state: not_affected
        justification: code_not_reachable
`

func TestReadChangeAppliesANewFileAndKeepsTheLastGoodParse(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "suppline.yml")
	if err := os.WriteFile(path, []byte(baseConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(baseConfig))

	parsed, next, err := readChange(path, sum)
	if err != nil || parsed != nil || next != sum {
		t.Fatalf("unchanged file applied: cfg=%v next-changed=%t err=%v", parsed, next != sum, err)
	}

	if err := os.WriteFile(path, []byte(withStatement), 0o644); err != nil {
		t.Fatal(err)
	}
	parsed, next, err = readChange(path, sum)
	if err != nil {
		t.Fatal(err)
	}
	if parsed == nil || len(parsed.Sync) != 1 || len(parsed.Sync[0].VEX) != 1 || parsed.Sync[0].VEX[0].ID != "CVE-1" {
		t.Fatalf("applied config = %+v", parsed)
	}
	sum = next

	if err := os.WriteFile(path, []byte("version: 1\nsync: [\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	parsed, next, err = readChange(path, sum)
	if err == nil || parsed != nil || next != sum {
		t.Fatalf("broken file applied: cfg=%v sum-changed=%t err=%v", parsed, next != sum, err)
	}

	if err := os.WriteFile(path, []byte(withStatement+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	parsed, next, err = readChange(path, sum)
	if err != nil || parsed == nil || len(parsed.Sync) != 1 || len(parsed.Sync[0].VEX) != 1 {
		t.Fatalf("fixed file was not applied: cfg=%v err=%v", parsed, err)
	}
	if next == sum {
		t.Fatal("fixed file kept the rejected hash")
	}
}

// A standby is elected after the file changed. Run must apply that change on
// its first check instead of taking the current file as already loaded.
func TestRunAppliesChangesMadeBeforeItStarted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "suppline.yml")
	if err := os.WriteFile(path, []byte(baseConfig), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := Fingerprint(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(withStatement), 0o644); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	applied := make(chan *config.RegsyncConfig, 1)
	go Run(ctx, nil, path, time.Millisecond, loaded, func(cfg *config.RegsyncConfig) {
		applied <- cfg
		cancel()
	})
	select {
	case cfg := <-applied:
		if len(cfg.Sync) != 1 || len(cfg.Sync[0].VEX) != 1 {
			t.Fatalf("applied config = %+v", cfg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("change made before Run started was not applied")
	}
}
