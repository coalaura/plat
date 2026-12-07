package acme

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	ChallengePath = "/-/acme/challenges"
	Lifetime      = 24 * time.Hour
	MaxChallenges = 100
)

type Config struct {
	Credentials []Credential `yaml:"credentials,omitempty"`
}

type Credential struct {
	ID          string   `yaml:"id"`
	TokenSHA256 string   `yaml:"token_sha256"`
	Names       []string `yaml:"names"`
	digest      [sha256.Size]byte
}

type Request struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Challenge struct {
	ID        string    `json:"id"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (config *Config) Validate() error {
	identities := make(map[string]bool, len(config.Credentials))
	digests := make(map[string]bool, len(config.Credentials))

	for index := range config.Credentials {
		credential := &config.Credentials[index]
		if !ValidID(credential.ID) || identities[credential.ID] {
			return errors.New("acme credentials need unique nonempty IDs using letters, digits, hyphens or underscores")
		}

		identities[credential.ID] = true

		digest, err := hex.DecodeString(credential.TokenSHA256)
		if err != nil || len(digest) != sha256.Size {
			return fmt.Errorf("acme credential %q needs a SHA-256 token digest", credential.ID)
		}

		copy(credential.digest[:], digest)

		canonical := hex.EncodeToString(digest)
		if digests[canonical] {
			return errors.New("acme credentials must use different tokens")
		}

		digests[canonical] = true

		if len(credential.Names) == 0 {
			return fmt.Errorf("acme credential %q needs at least one challenge name", credential.ID)
		}

		for position, name := range credential.Names {
			name = NormalizeName(name)
			if !ValidName(name) {
				return fmt.Errorf("invalid ACME challenge name %q", name)
			}

			credential.Names[position] = name
		}
	}

	return nil
}

func (config *Config) Authenticate(token string) *Credential {
	if len(token) < 32 || len(token) > 256 {
		return nil
	}

	digest := sha256.Sum256([]byte(token))

	for index := range config.Credentials {
		credential := &config.Credentials[index]
		if subtle.ConstantTimeCompare(digest[:], credential.digest[:]) == 1 {
			return credential
		}
	}

	return nil
}

func (credential *Credential) Allows(name string) bool {
	return slices.Contains(credential.Names, name)
}

func (request *Request) Validate() error {
	request.Name = NormalizeName(request.Name)
	if !ValidName(request.Name) {
		return errors.New("name must be an exact _acme-challenge DNS name")
	}

	if len(request.Value) != base64.RawURLEncoding.EncodedLen(sha256.Size) {
		return errors.New("value must be a base64url-encoded SHA-256 DNS-01 digest")
	}

	var decoded [sha256.Size]byte

	length, err := base64.RawURLEncoding.Strict().Decode(decoded[:], []byte(request.Value))
	if err != nil || length != sha256.Size {
		return errors.New("value must be a base64url-encoded SHA-256 DNS-01 digest")
	}

	return nil
}

func NormalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func ValidName(name string) bool {
	domain, found := strings.CutPrefix(name, "_acme-challenge.")
	if !found || len(name) > 253 || domain == "" {
		return false
	}

	for label := range strings.SplitSeq(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, character := range label {
			letter := character >= 'a' && character <= 'z'
			digit := character >= '0' && character <= '9'

			if !letter && !digit && character != '-' {
				return false
			}
		}
	}

	return true
}

func ValidID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}

	for _, character := range value {
		letter := character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z'
		digit := character >= '0' && character <= '9'

		if !letter && !digit && character != '-' && character != '_' {
			return false
		}
	}

	return true
}
