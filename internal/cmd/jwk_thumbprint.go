package cmd

import (
	"crypto"
	"encoding/base64"
	"errors"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/spf13/cobra"
)

func newJWKThumbprintCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "thumbprint [FILE...]",
		Short: "Print the RFC 7638 thumbprints of JWKs",
		Long: `Reads keys (a JWK, a JWK set, or PEM) from each FILE and prints the
RFC 7638 JWK thumbprint of each key on its own line: the SHA-256 hash of the
key's required members, base64url-encoded without padding. Use "-" as FILE, or
pipe the key in, to read from STDIN.

A private key and its public key have the same thumbprint, so the value can be
used as a kid that does not depend on which half is at hand.`,
		RunE: runJWKThumbprint,
	}

	cmd.Flags().StringP("key-format", "F", "json", "format of the input keys (json/pem)")
	cmd.Flags().StringP("output", "o", "-", "output to file")

	return cmd
}

func runJWKThumbprint(cmd *cobra.Command, args []string) (err error) {
	keyFormat, err := cmd.Flags().GetString("key-format")
	if err != nil {
		return err
	}
	outputPath, err := cmd.Flags().GetString("output")
	if err != nil {
		return err
	}

	if len(args) == 0 {
		args = []string{""}
	}

	thumbprints, err := thumbprintsOf(args, keyFormat)
	if err != nil {
		return err
	}

	output, err := openOutputFile(outputPath)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := output.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	return writeOutput(output, []byte(strings.Join(thumbprints, "\n")+"\n"))
}

// thumbprintsOf reads every input and returns the SHA-256 JWK thumbprint of
// each key in it, base64url-encoded, in input order.
func thumbprintsOf(inputs []string, format string) ([]string, error) {
	var thumbprints []string
	for _, input := range inputs {
		data, err := readInput(input)
		if err != nil {
			return nil, err
		}
		set, err := parseKeySet(data, format)
		if err != nil {
			return nil, err
		}
		// An empty set has nothing to print, and printing nothing with exit
		// status 0 would leave a script with an empty kid.
		if set.Len() == 0 {
			return nil, wrap(ErrParseKey, "key set contains no keys")
		}
		for i := range set.Len() {
			key, _ := set.Key(i)
			thumbprint, err := jwkThumbprint(key)
			if err != nil {
				return nil, err
			}
			thumbprints = append(thumbprints, thumbprint)
		}
	}
	return thumbprints, nil
}

// jwkThumbprint returns the RFC 7638 thumbprint of key with SHA-256, the hash
// RFC 7638 uses in its example and the one kid and jkt values are built with.
func jwkThumbprint(key jwk.Key) (string, error) {
	sum, err := key.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", wrap(ErrComputeThumbprint, err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}
