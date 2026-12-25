package plugins

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	zoraxyPlugin "imuslab.com/zoraxy/mod/plugins/zoraxy_plugin"
)

func specWithVersion(id string, major, minor, patch int) *zoraxyPlugin.IntroSpect {
	return &zoraxyPlugin.IntroSpect{ID: id, VersionMajor: major, VersionMinor: minor, VersionPatch: patch}
}

func TestCheckDownloadedSpec(t *testing.T) {
	const id = "com.example.plugin"
	installed := &Plugin{Spec: specWithVersion(id, 1, 2, 3)}

	tests := []struct {
		name       string
		downloaded *zoraxyPlugin.IntroSpect
		wantErr    string
	}{
		{"newer than installed", specWithVersion(id, 1, 2, 4), ""},
		{"newer than the store index", specWithVersion(id, 1, 3, 0), ""},
		{"same as installed", specWithVersion(id, 1, 2, 3), "not newer"},
		{"older than installed", specWithVersion(id, 1, 1, 9), "not newer"},
		{"different plugin", specWithVersion("com.other.plugin", 1, 2, 4), "does not match the installed plugin ID"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checkDownloadedSpec(tt.downloaded, id, installed)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tt.wantErr, err)
			}
		})
	}
}

func TestVerifyDownloadedPluginIntrospectsBinary(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake plugin is not supported on windows")
	}
	const id = "com.example.plugin"
	fakeBinary := filepath.Join(t.TempDir(), "plugin")
	script := "#!/bin/sh\necho '{\"id\":\"" + id + "\",\"name\":\"Example\",\"version_major\":1,\"version_minor\":2,\"version_patch\":3}'\n"
	if err := os.WriteFile(fakeBinary, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	m := &Manager{}
	installed := &Plugin{Spec: specWithVersion(id, 1, 2, 3)}
	err := m.verifyDownloadedPlugin(fakeBinary, id, installed)
	if err == nil || !strings.Contains(err.Error(), "download provides v1.2.3") {
		t.Fatalf("expected a not-newer error, got %v", err)
	}
}

func TestRenameWithRetry(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "new")
	dst := filepath.Join(dir, "old")
	if err := os.WriteFile(dst, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	// A missing source makes every attempt fail and must leave dst untouched
	if err := renameWithRetry(src, dst, 3, time.Millisecond); err == nil {
		t.Fatal("expected an error")
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "old" {
		t.Fatalf("destination changed after a failed rename: %q, %v", got, err)
	}

	// The source showing up during the retries is enough to succeed
	done := make(chan error, 1)
	go func() {
		time.Sleep(30 * time.Millisecond)
		err := os.WriteFile(src+".tmp", []byte("new"), 0o644)
		if err == nil {
			err = os.Rename(src+".tmp", src)
		}
		done <- err
	}()
	if err := renameWithRetry(src, dst, 100, 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "new" {
		t.Fatalf("destination not replaced: %q, %v", got, err)
	}
}
