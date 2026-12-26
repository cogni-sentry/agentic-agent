//go:build darwin || linux

package scanner

import (
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ai-asset-discovery/internal/model"
)

func TestFileScannerSkipsFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "blocked.json")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("create FIFO: %v", err)
	}

	scanner := NewFileScanner()
	contentResult := make(chan bool, 1)
	go func() {
		_, matched := scanner.checkFileContent(fifo, "gpt-4")
		contentResult <- matched
	}()
	select {
	case matched := <-contentResult:
		if matched {
			t.Fatal("FIFO content unexpectedly matched")
		}
	case <-time.After(time.Second):
		t.Fatal("FIFO open blocked content scanning")
	}

	globMatches, err := expandRecursiveGlobContextWithBudget(
		t.Context(),
		filepath.Join(dir, "**", "*.json"),
		4,
		newFileScanBudget(model.FileRule{}),
		nil,
	)
	if err != nil {
		t.Fatalf("expand recursive glob: %v", err)
	}
	if len(globMatches) != 0 {
		t.Fatalf("recursive glob included non-regular files: %#v", globMatches)
	}

	walked, err := scanner.walkDirWithBudget(
		dir,
		4,
		newFileScanBudget(model.FileRule{}),
	)
	if err != nil {
		t.Fatalf("walk directory: %v", err)
	}
	if len(walked) != 0 {
		t.Fatalf("directory walk included non-regular files: %#v", walked)
	}
}
