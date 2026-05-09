package ca

import (
	"path/filepath"
	"runtime"
	"testing"
)

func TestDefaultDir(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/tmp/xdg")
	got, err := DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir error: %v", err)
	}

	if runtime.GOOS == "windows" {
		// On Windows, APPDATA wins regardless of XDG_CONFIG_HOME.
		t.Setenv("APPDATA", `C:\Users\test\AppData\Roaming`)
		got, err = DefaultDir()
		if err != nil {
			t.Fatalf("DefaultDir error: %v", err)
		}
		want := filepath.Join(`C:\Users\test\AppData\Roaming`, "clef", "proxy")
		if got != want {
			t.Errorf("got %q, want %q", got, want)
		}
		return
	}

	want := filepath.Join("/tmp/xdg", "clef", "proxy")
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestDefaultDirHomeFallback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("home fallback only applies to unix")
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("HOME", "/tmp/home")
	got, err := DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir error: %v", err)
	}
	want := filepath.Join("/tmp/home", ".config", "clef", "proxy")
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
