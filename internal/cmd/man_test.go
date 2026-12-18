package cmd

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManInstallsPagesToConfiguredDir(t *testing.T) {
	// Redirect the install directory so `man` runs without root or system writes.
	orig := manInstallDir
	dst := t.TempDir()
	manInstallDir = dst
	defer func() { manInstallDir = orig }()

	cmd := newRootCmd()
	cmd.SetArgs([]string{"man"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("man() failed: %v", err)
	}
	pages, err := filepath.Glob(filepath.Join(dst, "*.1.gz"))
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) == 0 {
		t.Error("man() installed no pages")
	}
	for _, tt := range []struct {
		name string
		want []string
	}{
		{"jose-man", []string{"Generate man-pages under /usr/share/man/man1", "sudo jose man"}},
		{"jose-jwk-generate", []string{"Generate a private JWK", "elliptic curve for EC", "key size in bits", "key ID (kid)"}},
		{"jose-jws-verify", []string{"Verify JWS messages", "At least one of the provided JWK must contain the same key ID"}},
		{"jose-jwe-encrypt", []string{"Encrypt a payload into a JWE message", "Content encryption algorithm name", "Enable compression"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f, err := os.Open(filepath.Join(dst, tt.name+".1.gz"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := f.Close(); err != nil {
					t.Error(err)
				}
			})
			page, err := gzip.NewReader(f)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := page.Close(); err != nil {
					t.Error(err)
				}
			})
			if page.Name != tt.name {
				t.Errorf("gzip name = %q, want %q", page.Name, tt.name)
			}
			body, err := io.ReadAll(page)
			if err != nil {
				t.Fatal(err)
			}
			// Roff escapes hyphens in the rendered manual.
			content := strings.ReplaceAll(string(body), `\-`, "-")
			for _, want := range tt.want {
				if !strings.Contains(content, want) {
					t.Errorf("installed page lacks %q", want)
				}
			}
		})
	}
}

func TestGenerateManpagesReportsWriteError(t *testing.T) {
	t.Parallel()
	// A destination directory that does not exist makes the copy step fail when
	// it tries to create each page there.
	dst := filepath.Join(t.TempDir(), "no-such-dir")
	if err := generateManpages(dst); err == nil {
		t.Error("generateManpages should fail when the destination does not exist")
	}
}

func TestGenerateManpages(t *testing.T) {
	t.Parallel()

	t.Run("Generate man pages", func(t *testing.T) {
		dst, err := os.MkdirTemp("", "test")
		if err != nil {
			t.Fatalf("Failed to create temp dir: %v", err)
		}
		defer func() {
			if removeErr := os.RemoveAll(dst); removeErr != nil {
				t.Fatal(removeErr)
			}
		}()

		if err := generateManpages(dst); err != nil {
			t.Fatalf("generateManpages() failed: %v", err)
		}

		manFiles, err := filepath.Glob(filepath.Join(dst, "*.1.gz"))
		if err != nil {
			t.Errorf("Failed to glob man files: %v", err)
		}
		if len(manFiles) == 0 {
			t.Error("No man files found")
		}
	})
}

func TestGenerateManpagesReportsTempDirError(t *testing.T) {
	// The pages are rendered in a temporary directory first; when none can be
	// made, nothing is installed and the error is returned.
	missing := filepath.Join(t.TempDir(), "no-such-dir")
	// os.TempDir reads TMPDIR on Unix and TMP, then TEMP, on Windows.
	t.Setenv("TMPDIR", missing)
	t.Setenv("TMP", missing)
	t.Setenv("TEMP", missing)
	dst := t.TempDir()
	if err := generateManpages(dst); err == nil {
		t.Error("generateManpages should fail when no temporary directory can be made")
	}
	pages, err := filepath.Glob(filepath.Join(dst, "*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 0 {
		t.Errorf("no page should be installed, got %v", pages)
	}
}

func TestCopyManpagesReportsSourceErrors(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		source func(t *testing.T) string
	}{
		{
			name:   "missing source page fails to open",
			source: func(t *testing.T) string { return filepath.Join(t.TempDir(), "jose.1") },
		},
		{
			name:   "directory as source page fails to copy",
			source: func(t *testing.T) string { return t.TempDir() },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if err := copyManpages([]string{tt.source(t)}, t.TempDir()); err == nil {
				t.Error("copyManpages should fail")
			}
		})
	}
}
