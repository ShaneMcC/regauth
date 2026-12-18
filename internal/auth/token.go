package auth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func init() {
	// Registry 2.x rejects tokens whose "aud" is an array ("malformed token"),
	// so emit a single audience as a plain string.
	jwt.MarshalSingleStringAsArray = false
}

// Issuer signs registry bearer tokens as described by the distribution token
// authentication spec.
type Issuer struct {
	Issuer  string
	Service string
	TTL     time.Duration

	key    crypto.Signer
	method jwt.SigningMethod
	kid    string
	x5c    []string
}

// ResourceActions is one entry of the "access" claim.
type ResourceActions struct {
	Type    string   `json:"type"`
	Name    string   `json:"name"`
	Actions []string `json:"actions"`
}

type claims struct {
	jwt.RegisteredClaims
	Access []ResourceActions `json:"access"`
}

// LoadOrCreateIssuer loads the signing key and certificate, generating a new
// self-signed pair if neither file exists. The certificate must be given to the
// registry as auth.token.rootcertbundle.
func LoadOrCreateIssuer(keyPath, certPath, issuer, service string, ttl time.Duration) (*Issuer, error) {
	_, kerr := os.Stat(keyPath)
	_, cerr := os.Stat(certPath)
	if errors.Is(kerr, os.ErrNotExist) && errors.Is(cerr, os.ErrNotExist) {
		if err := generateKeyPair(keyPath, certPath, issuer); err != nil {
			return nil, fmt.Errorf("generating token key pair: %w", err)
		}
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	key, err := parsePrivateKey(keyPEM)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", keyPath, err)
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("parsing %s: no PEM data", certPath)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", certPath, err)
	}

	iss := &Issuer{Issuer: issuer, Service: service, TTL: ttl, key: key}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		iss.method = jwt.SigningMethodRS256
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			iss.method = jwt.SigningMethodES256
		case elliptic.P384():
			iss.method = jwt.SigningMethodES384
		default:
			return nil, fmt.Errorf("unsupported EC curve")
		}
	default:
		return nil, fmt.Errorf("unsupported key type %T", key)
	}
	if iss.kid, err = libtrustKeyID(key.Public()); err != nil {
		return nil, err
	}
	// Including the certificate lets both registry 2.x and 3.x verify the
	// token against rootcertbundle regardless of how they derive key IDs.
	iss.x5c = []string{base64.StdEncoding.EncodeToString(cert.Raw)}
	return iss, nil
}

// Issue creates a signed token for subject with the given access.
func (i *Issuer) Issue(subject string, access []ResourceActions) (token string, issuedAt time.Time, err error) {
	now := time.Now()
	jti := make([]byte, 16)
	if _, err = rand.Read(jti); err != nil {
		return
	}
	if access == nil {
		access = []ResourceActions{}
	}
	c := claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    i.Issuer,
			Subject:   subject,
			Audience:  jwt.ClaimStrings{i.Service},
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now.Add(-5 * time.Second)),
			ExpiresAt: jwt.NewNumericDate(now.Add(i.TTL)),
			ID:        base64.RawURLEncoding.EncodeToString(jti),
		},
		Access: access,
	}
	t := jwt.NewWithClaims(i.method, c)
	t.Header["kid"] = i.kid
	t.Header["x5c"] = i.x5c
	token, err = t.SignedString(i.key)
	return token, now, err
}

// PublicKey is exposed for tests.
func (i *Issuer) PublicKey() crypto.PublicKey { return i.key.Public() }

// libtrustKeyID computes the key ID format the docker registry (via libtrust)
// expects: base32 of the first 240 bits of the SHA256 of the DER public key,
// in colon-separated groups of four.
func libtrustKeyID(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	enc := base32.StdEncoding.EncodeToString(sum[:30])
	var parts []string
	for i := 0; i < len(enc); i += 4 {
		parts = append(parts, enc[i:i+4])
	}
	return strings.Join(parts, ":"), nil
}

func parsePrivateKey(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("no PEM data")
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported key type %T", k)
	}
	return s, nil
}

func generateKeyPair(keyPath, certPath, cn string) error {
	key, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(20, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return err
	}
	return os.WriteFile(certPath, certPEM, 0o644)
}
