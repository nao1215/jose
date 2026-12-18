package cmd

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestWrap(t *testing.T) {
	t.Parallel()

	type args struct {
		e   error
		msg string
	}
	tests := []struct {
		name       string
		args       args
		wantErrMsg string
	}{
		{
			name: "wrap error message",
			args: args{
				e:   errors.New("new error"),
				msg: "message",
			},
			wantErrMsg: "new error: message",
		},
		{
			name: "make new error because user not specify nil for error",
			args: args{
				e:   nil,
				msg: "make new error",
			},
			wantErrMsg: "make new error",
		},
		{
			name: "Return error(e) as it is",
			args: args{
				e:   errors.New("this is return value"),
				msg: "",
			},
			wantErrMsg: "this is return value",
		},
	}
	for _, tt := range tests {
		tt := tt

		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := wrap(tt.args.e, tt.args.msg)
			if got == nil {
				t.Fatal("expect return error, however errfmt.Wrap() return nil")
			}
			if got.Error() != tt.wantErrMsg {
				t.Errorf("want=%s, got=%s", tt.wantErrMsg, got.Error())
			}
		})
	}
}

func TestCommandValidationMessages(t *testing.T) {
	t.Parallel()
	key := filepath.Join("testdata", "jwe", "ec.jwk")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"sign without a key", []string{"jws", "sign", "-a", "ES256"}, "key file required (you must specify --key option)"},
		{"sign without an algorithm", []string{"jws", "sign", "-k", key}, "signature algorithm is one of"},
		{"verify without a key", []string{"jws", "verify", "-a", "ES256"}, "key file required (you must specify --key option)"},
		{"verify without an algorithm", []string{"jws", "verify", "-k", key}, "signature algorithm is one of"},
		{"encrypt without a key", []string{"jwe", "encrypt", "-c", "A128GCM", "-K", "ECDH-ES"}, "key file required (you must specify --key option)"},
		{"encrypt without a content algorithm", []string{"jwe", "encrypt", "-k", key, "-K", "ECDH-ES"}, "content encryption is one of"},
		{"encrypt without a key algorithm", []string{"jwe", "encrypt", "-k", key, "-c", "A128GCM"}, "invalid key encryption"},
		{"decrypt without a key", []string{"jwe", "decrypt"}, "key file required (you must specify --key option)"},
		{"decrypt with an unknown algorithm", []string{"jwe", "decrypt", "-k", key, "-K", "unknown"}, "invalid key encryption"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cmd := newRootCmd()
			cmd.SetArgs(tt.args)
			if err := cmd.Execute(); err == nil || !strings.HasPrefix(err.Error(), tt.want) {
				t.Errorf("error = %v, want diagnostic starting with %q", err, tt.want)
			}
		})
	}
}

func TestCommandsRequiringOneKeyReportKeyCountError(t *testing.T) {
	t.Parallel()
	payload := filepath.Join("testdata", "jwe", "payload.txt")
	message := filepath.Join("testdata", "jwe", "message.jwe")
	for _, set := range []struct{ name, data string }{
		{"empty set", `{"keys":[]}`},
		{"two keys", `{"keys":[` + rfc8037Key + `,` + rfc7638Key + `]}`},
	} {
		t.Run(set.name, func(t *testing.T) {
			t.Parallel()
			path := writeFile(t, "keys.json", set.data)
			for _, args := range [][]string{
				{"jws", "sign", "-a", "EdDSA", "-k", path, payload},
				{"jwe", "encrypt", "-c", "A128GCM", "-K", "ECDH-ES", "-k", path, payload},
				{"jwe", "decrypt", "-k", path, message},
			} {
				cmd := newRootCmd()
				cmd.SetArgs(args)
				const want = "jwk file must contain exactly one key"
				if err := cmd.Execute(); err == nil || err.Error() != want {
					t.Errorf("%s %s error = %v, want %q", args[0], args[1], err, want)
				}
			}
		})
	}
}
