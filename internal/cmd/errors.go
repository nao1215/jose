package cmd

import (
	"errors"
	"fmt"
)

var (
	ErrNoOptions                = errors.New("no options specified")
	ErrRequireFileName          = errors.New(`filename required (use "-" to read from stdin)`)
	ErrOpenFile                 = errors.New("failed to open file")
	ErrReadFile                 = errors.New("failed to read file")
	ErrEllipticCurveType        = errors.New("elliptic curve type is 'P-256', 'P-384', 'P-521' (EC) or 'Ed25519', 'X25519' (OKP)")
	ErrInvalidCurve             = errors.New("invalid elliptic curve")
	ErrRequireCurve             = errors.New("EC and OKP keys require --curve")
	ErrRequireKeyFile           = errors.New("key file required (you must specify --key option)")
	ErrKeyType                  = errors.New("key type is one of 'RSA', 'EC', 'OKP', 'oct'")
	ErrKeySize                  = errors.New("key size must be in bits, a multiple of 8 and at least 256 (default = 2048)")
	ErrPemForOct                = errors.New("oct (symmetric) keys support only json output (do not use --output-format pem)")
	ErrPublicKeyForOct          = errors.New("oct (symmetric) keys have no public key (do not use --public-key)")
	ErrPemForX25519             = errors.New("OKP X25519 keys support only json output (do not use --output-format pem)")
	ErrInvalidAlgorithm         = errors.New("signature algorithm is one of 'ES256' 'ES384' 'ES512' 'EdDSA' 'HS256' 'HS384' 'HS512' 'PS256' 'PS384' 'PS512' 'RS256' 'RS384' 'RS512'")
	ErrUnsupportedShell         = errors.New("unsupported shell (supported: bash, zsh, fish)")
	ErrInvalidKeyFormat         = errors.New("invalid output format (only support json or pem)")
	ErrInvalidKeyEncryption     = errors.New("invalid key encryption; the supported key encryption can be checked with 'jose jwa -K'")
	ErrInvalidContentEncryption = errors.New("content encryption is one of 'A128CBC-HS256', 'A128GCM', 'A192CBC-HS384', 'A192GCM', 'A256CBC-HS512', 'A256GCM'")
	ErrFormatKeyInPem           = errors.New("failed to format key in PEM format")
	ErrWriteKey                 = errors.New("failed to write key")
	ErrEmptyKey                 = errors.New("key did not exist after key generation")
	ErrEmptyAlogorithm          = errors.New("sign alogorithm is empty")
	ErrNotContainKey            = errors.New("jwk file must contain exactly one key")
	ErrParseKey                 = errors.New("failed to parse key")
	ErrParseHeader              = errors.New("failed to parse header")
	ErrParseMessage             = errors.New("failed to parse message")
	ErrSignPayload              = errors.New("failed to sign payload")
	ErrVerifyJWSMessage         = errors.New("failed to verify jws message")
	ErrRetriveKey               = errors.New("failed to retrieve public key")
	ErrSerializeJOSN            = errors.New("failed to serialize to JSON")
	ErrWriteJSON                = errors.New("failed to write JSON")
	ErrCreateFile               = errors.New("failed to create file")
	ErrEncrypt                  = errors.New("failed to encrypt message")
	ErrDecrypt                  = errors.New("failed to decrypt message")
	ErrWriteOutput              = errors.New("failed to write output")
	ErrGenerateRSA              = errors.New("failed to generate RSA private key")
	ErrGenertateECDSA           = errors.New("failed to generate ECDSA private key")
	ErrGenerateEd25519          = errors.New("failed to generate ed25519 private key")
	ErrGenerateX25519           = errors.New("failed to generate X25519 private key")
	ErrGenerateOctetSeq         = errors.New("failed to generate octet sequence key")
	ErrGeneratePublicKey        = errors.New("failed to generate public keys")
	ErrGenerateJWKFromRawKey    = errors.New("failed to generate new JWK from raw key")
	ErrInvalidKeyUse            = errors.New("key use is one of 'sig', 'enc'")
	ErrInvalidKeyAlgorithm      = errors.New("unsupported key algorithm; the supported names can be checked with 'jose jwa -s' and 'jose jwa -K'")
	ErrKeyUseMismatch           = errors.New("--use does not match --alg")
	ErrKeyAlgorithmMismatch     = errors.New("--alg does not match the key type")
	ErrKeyParametersForPem      = errors.New("--kid, --alg, --use, and --set need json output (PEM cannot carry them)")
	ErrSetKeyParameter          = errors.New("failed to set key parameter")
	ErrSymmetricKeyHasNoPublic  = errors.New("oct (symmetric) keys have no public key")
	ErrKeyParametersNeedOneKey  = errors.New("--kid, --alg, and --use need exactly one input key")
	ErrDuplicateKeyID           = errors.New("duplicate key ID (kid) across the input keys")
	ErrComputeThumbprint        = errors.New("failed to compute JWK thumbprint")
)

// wrap return wrapping error with message.
// If e is nil, return new error with msg. If msg is empty string, return e.
func wrap(e error, msg string) error {
	if e == nil {
		return errors.New(msg)
	}
	if msg == "" {
		return e
	}
	return fmt.Errorf("%w: %s", e, msg)
}
