package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// rfc7638Key is the RSA public key of RFC 7638 section 3.1, whose thumbprint
// the RFC gives as rfc7638Thumbprint.
const rfc7638Key = `{"kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw","e":"AQAB","alg":"RS256","kid":"2011-04-29"}`

const rfc7638Thumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"

// rfc8037Key is the Ed25519 private key of RFC 8037 appendix A.1; A.3 gives
// its thumbprint as rfc8037Thumbprint.
const rfc8037Key = `{"kty":"OKP","crv":"Ed25519","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}`

const rfc8037Thumbprint = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"

func writeTempFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestThumbprintsOf(t *testing.T) {
	t.Parallel()

	t.Run("matches the RFC 7638 example", func(t *testing.T) {
		t.Parallel()
		got, err := thumbprintsOf([]string{writeTempFile(t, "rsa.jwk", rfc7638Key)}, "json")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0] != rfc7638Thumbprint {
			t.Errorf("got %v, want [%s]", got, rfc7638Thumbprint)
		}
	})

	t.Run("matches the RFC 8037 Ed25519 example from the private key", func(t *testing.T) {
		t.Parallel()
		got, err := thumbprintsOf([]string{writeTempFile(t, "ed.jwk", rfc8037Key)}, "json")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0] != rfc8037Thumbprint {
			t.Errorf("got %v, want [%s]", got, rfc8037Thumbprint)
		}
	})

	t.Run("gives a private key and its public key the same thumbprint", func(t *testing.T) {
		t.Parallel()
		priv := genKeyWith(t, &jwkGenerater{KeyType: "EC", Curve: "P-256", KeyID: "k"})
		pub := genKeyPublicOf(t, priv)
		got, err := thumbprintsOf([]string{priv, pub}, "json")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 || got[0] != got[1] {
			t.Errorf("private and public thumbprints differ: %v", got)
		}
	})

	t.Run("prints one thumbprint per key in input order", func(t *testing.T) {
		t.Parallel()
		set := `{"keys":[` + rfc8037Key + `,` + rfc7638Key + `]}`
		got, err := thumbprintsOf([]string{
			writeTempFile(t, "set.json", set),
			writeTempFile(t, "rsa.jwk", rfc7638Key),
		}, "json")
		if err != nil {
			t.Fatal(err)
		}
		want := []string{rfc8037Thumbprint, rfc7638Thumbprint, rfc7638Thumbprint}
		if len(got) != len(want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("got[%d] = %s, want %s", i, got[i], want[i])
			}
		}
	})

	t.Run("reads PEM", func(t *testing.T) {
		t.Parallel()
		pem := genKey(t, "EC", "P-256", 2048, "pem", false)
		got, err := thumbprintsOf([]string{pem}, "pem")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || len(got[0]) != 43 {
			t.Errorf("got %v, want one 43-character thumbprint", got)
		}
	})

	t.Run("accepts an oct key", func(t *testing.T) {
		t.Parallel()
		oct := genKeyWith(t, &jwkGenerater{KeyType: "oct", KeySize: 256})
		got, err := thumbprintsOf([]string{oct}, "json")
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || len(got[0]) != 43 {
			t.Errorf("got %v, want one 43-character thumbprint", got)
		}
	})

	t.Run("rejects an empty key set", func(t *testing.T) {
		t.Parallel()
		_, err := thumbprintsOf([]string{writeTempFile(t, "empty.json", `{"keys":[]}`)}, "json")
		if !errors.Is(err, ErrParseKey) {
			t.Errorf("err = %v, want %v", err, ErrParseKey)
		}
	})

	t.Run("reports a missing file", func(t *testing.T) {
		t.Parallel()
		_, err := thumbprintsOf([]string{filepath.Join(t.TempDir(), "nope")}, "json")
		if !errors.Is(err, ErrOpenFile) {
			t.Errorf("err = %v, want %v", err, ErrOpenFile)
		}
	})

	t.Run("rejects an unknown key format", func(t *testing.T) {
		t.Parallel()
		_, err := thumbprintsOf([]string{writeTempFile(t, "rsa.jwk", rfc7638Key)}, "der")
		if !errors.Is(err, ErrInvalidKeyFormat) {
			t.Errorf("err = %v, want %v", err, ErrInvalidKeyFormat)
		}
	})
}

func TestCLIJWKThumbprint(t *testing.T) {
	key := writeTempFile(t, "rsa.jwk", rfc7638Key)

	out, code := runCLI(t, "jwk", "thumbprint", key)
	if code != 0 {
		t.Fatalf("exit code = %d", code)
	}
	// getStdout trims the captured output; the file below keeps the newline.
	if out != rfc7638Thumbprint {
		t.Errorf("stdout = %q, want %q", out, rfc7638Thumbprint)
	}

	path := filepath.Join(t.TempDir(), "kid.txt")
	if _, code := runCLI(t, "jwk", "thumbprint", "-o", path, key); code != 0 {
		t.Fatalf("exit code with -o = %d", code)
	}
	written, err := os.ReadFile(path) // #nosec G304 -- test temp file
	if err != nil {
		t.Fatal(err)
	}
	if string(written) != rfc7638Thumbprint+"\n" {
		t.Errorf("file = %q, want %q", written, rfc7638Thumbprint+"\n")
	}
}

func TestJWKThumbprintSetFromStdin(t *testing.T) {
	withStdinPipe(t, `{"keys":[`+rfc8037Key+`,`+rfc7638Key+`]}`)
	path := filepath.Join(t.TempDir(), "thumbprints")
	cmd := newRootCmd()
	cmd.SetArgs([]string{"jwk", "thumbprint", "-F", "json", "-o", path})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := rfc8037Thumbprint + "\n" + rfc7638Thumbprint + "\n"; string(got) != want {
		t.Errorf("thumbprint lines = %q, want %q", got, want)
	}
}

func TestJWKThumbprintEmptySetPreservesOutput(t *testing.T) {
	t.Parallel()
	path := writeFile(t, "kid.txt", rfc7638Thumbprint)
	empty := writeFile(t, "empty.json", `{"keys":[]}`)
	cmd := newRootCmd()
	cmd.SetArgs([]string{"jwk", "thumbprint", "-o", path, empty})
	const want = "failed to parse key: key set contains no keys"
	if err := cmd.Execute(); err == nil || err.Error() != want {
		t.Errorf("error = %v, want %q", err, want)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != rfc7638Thumbprint {
		t.Error("failed thumbprint replaced the previous kid")
	}
}
