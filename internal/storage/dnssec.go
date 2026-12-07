package storage

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"plat/internal/dnssec"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/miekg/dns"
)

const (
	DNSSECPath = "data/dnssec.yml"

	DNSSECTTL      = 3600
	DNSSECLifetime = 14 * 24 * time.Hour
	DNSSECRenewal  = 24 * time.Hour
)

// Keys are part of the durable authoritative state, but never included in management API responses.
// Configurations are immutable after publication.
type DNSSECConfig struct {
	Enabled     bool     `yaml:"enabled" json:"enabled"`
	Provider    string   `yaml:"provider" json:"provider"`
	Nameservers []string `yaml:"nameservers,omitempty" json:"nameservers,omitempty"`
	DNSKEY      string   `yaml:"dnskey,omitempty" json:"dnskey,omitempty"`
	PrivateKey  string   `yaml:"private_key,omitempty" json:"private_key,omitempty"`
	signer      crypto.Signer
	key         *dns.DNSKEY
}

type DNSSECDetails struct {
	Configured   bool     `json:"configured"`
	Enabled      bool     `json:"enabled"`
	Provider     string   `json:"provider"`
	Status       string   `json:"status"`
	Nameservers  []string `json:"nameservers,omitempty"`
	DSRecord     string   `json:"ds_record,omitempty"`
	Digest       string   `json:"digest,omitempty"`
	DigestType   string   `json:"digest_type,omitempty"`
	Algorithm    string   `json:"algorithm,omitempty"`
	PublicKey    string   `json:"public_key,omitempty"`
	KeyTag       uint16   `json:"key_tag"`
	Flags        uint16   `json:"flags"`
	Protocol     uint8    `json:"protocol"`
	DNSKEYRecord string   `json:"dnskey_record,omitempty"`
}

type DNSSECRequest struct {
	Enabled         bool     `json:"enabled"`
	Provider        string   `json:"provider"`
	Algorithm       uint8    `json:"algorithm"`
	Nameservers     []string `json:"nameservers"`
	ParentDSRemoved bool     `json:"parent_ds_removed"`
}

type SignedZone = dnssec.SignedZone

func (s *Storage) LoadDNSSEC() error {
	legacy := false

	for _, zone := range s.zones {
		if zone == nil {
			return errors.New("nil saved zone")
		}

		legacy = legacy || zone.state == nil
	}

	if !legacy {
		return nil
	}

	file, err := os.Open(filepath.Join(filepath.Dir(s.path), "dnssec.yml"))
	if os.IsNotExist(err) {
		return nil
	}

	if err != nil {
		return err
	}

	defer file.Close()

	var configurations map[string]*DNSSECConfig

	err = yaml.NewDecoder(file).Decode(&configurations)
	if err != nil {
		return fmt.Errorf("load DNSSEC: %w", err)
	}

	for id, zone := range s.zones {
		config := zone.dnssec

		if zone.state == nil {
			config = configurations[id]
		}

		if config == nil {
			continue
		}

		if config == nil || (config.Provider != "plat" && config.Provider != "cloudflare") {
			return fmt.Errorf("invalid DNSSEC configuration for %s", zone.Name)
		}

		config.Nameservers, err = normalizeNameservers(config.Nameservers)
		if err != nil {
			return err
		}

		if config.Provider == "plat" || config.DNSKEY != "" || config.PrivateKey != "" {
			err = config.loadKey(zone.Name)
			if err != nil {
				return fmt.Errorf("DNSSEC key for %s: %w", zone.Name, err)
			}
		}

		if config.Provider == "cloudflare" && (zone.IsLocal() || len(config.Nameservers) == 0) {
			return fmt.Errorf("invalid Cloudflare DNSSEC configuration for %s", zone.Name)
		}

		zone.dnssec = config
	}

	return nil
}

func (s *Storage) DNSSECDetails(ctx context.Context, id, provider string) (DNSSECDetails, error) {
	s.mx.RLock()
	zone, exists := s.zones[id]
	if !exists {
		s.mx.RUnlock()

		return DNSSECDetails{}, errLocalZoneNotFound
	}

	config := zone.dnssec
	s.mx.RUnlock()

	if provider == "cloudflare" || (provider == "" && config != nil && config.Provider == "cloudflare") {
		if s.client == nil || zone.IsLocal() {
			return DNSSECDetails{}, errors.New("cloudflare DNSSEC requires a connected Cloudflare zone")
		}

		details, err := s.client.GetDNSSEC(ctx, id)
		if err != nil {
			return DNSSECDetails{}, err
		}

		details.Nameservers, err = s.client.DNSSECNameservers(ctx, id)
		if err != nil {
			return DNSSECDetails{}, err
		}

		details.Configured = config != nil && config.Enabled && config.Provider == "cloudflare"

		return details, nil
	}

	if provider != "" && provider != "plat" {
		return DNSSECDetails{}, errors.New("unknown DNSSEC provider")
	}

	if config == nil {
		return DNSSECDetails{Provider: "plat", Status: "disabled"}, nil
	}

	if config.Provider != "plat" {
		retained := *config
		retained.Provider = "plat"
		retained.Enabled = false

		return retained.details(), nil
	}

	return config.details(), nil
}

func (s *Storage) ConfigureDNSSEC(ctx context.Context, id string, request DNSSECRequest) (DNSSECDetails, error) {
	s.commitMu.Lock()
	defer s.commitMu.Unlock()

	if s.readOnly {
		return DNSSECDetails{}, ErrReadOnly
	}

	zone := cloneZone(s.zones[id])
	if zone == nil {
		return DNSSECDetails{}, errLocalZoneNotFound
	}

	zone.mx.RLock()
	previous := zone.dnssec
	zone.mx.RUnlock()

	if request.Provider == "" {
		request.Provider = "plat"
	}

	if request.Provider != "plat" && request.Provider != "cloudflare" {
		return DNSSECDetails{}, errors.New("unknown DNSSEC provider")
	}

	if request.Algorithm != 0 {
		if request.Provider == "cloudflare" {
			return DNSSECDetails{}, errors.New("Cloudflare manages its own DNSSEC algorithm")
		}

		if !dnssec.SupportedAlgorithm(request.Algorithm) {
			return DNSSECDetails{}, errors.New("unsupported DNSSEC algorithm: choose 8, 10, 13, 14, 15, 16 or 18")
		}

		if previous != nil && previous.Enabled && previous.key != nil && request.Algorithm != previous.key.Algorithm {
			return DNSSECDetails{}, errors.New("disable DNSSEC and remove the parent DS before changing algorithm")
		}
	}

	if previous != nil && previous.Enabled {
		if request.Provider != previous.Provider {
			return DNSSECDetails{}, errors.New("disable DNSSEC and remove the parent DS before changing signer")
		}

		if !request.Enabled && !request.ParentDSRemoved {
			return DNSSECDetails{}, errors.New("remove the DS record from the parent zone before disabling DNSSEC")
		}
	}

	config := &DNSSECConfig{Enabled: request.Enabled, Provider: request.Provider}

	if previous != nil {
		config.DNSKEY = previous.DNSKEY
		config.PrivateKey = previous.PrivateKey
		config.key = previous.key
		config.signer = previous.signer
	}

	if previous != nil && previous.Provider == request.Provider {
		*config = *previous
		config.Enabled = request.Enabled
	}

	var (
		err           error
		remoteDetails DNSSECDetails
	)

	if config.Provider == "cloudflare" {
		if zone.IsLocal() || s.client == nil {
			return DNSSECDetails{}, errors.New("cloudflare DNSSEC requires a connected Cloudflare zone")
		}

		if !request.Enabled && !request.ParentDSRemoved {
			remoteDetails, err = s.client.GetDNSSEC(ctx, id)
			if err != nil {
				return DNSSECDetails{}, err
			}

			if remoteDetails.Enabled {
				return DNSSECDetails{}, errors.New("remove the DS record from the parent zone before disabling DNSSEC")
			}
		}

		config.Nameservers, err = s.client.DNSSECNameservers(ctx, id)
		if err != nil {
			return DNSSECDetails{}, err
		}
	} else {
		algorithm := request.Algorithm
		if algorithm == 0 {
			algorithm = dns.ED25519

			if config.key != nil {
				algorithm = config.key.Algorithm
			}
		}

		if !request.Enabled && config.key != nil && algorithm != config.key.Algorithm {
			return DNSSECDetails{}, errors.New("select the DNSSEC algorithm when enabling signing")
		}

		if request.Enabled {
			config.Nameservers, err = normalizeNameservers(request.Nameservers)
			if err != nil {
				return DNSSECDetails{}, err
			}
		}

		if config.key == nil || config.key.Algorithm != algorithm {
			err = config.generateKey(zone.Name, algorithm)
			if err != nil {
				return DNSSECDetails{}, err
			}
		}
	}

	if config.Enabled && config.Provider == "plat" {
		var snapshot *SignedZone

		snapshot, err = buildSignedZone(zone.Name, zone.Records, config, zone.nextSerial(), time.Now(), s.localAutoTTL)
		if err != nil {
			return DNSSECDetails{}, err
		}

		zone.serial = snapshot.Nodes[snapshot.Name].Sets[dns.TypeSOA].Records[0].(*dns.SOA).Serial
	}

	if config.Provider == "cloudflare" {
		remoteDetails, err = s.client.SetDNSSEC(ctx, id, config.Enabled)
		if err != nil {
			return DNSSECDetails{}, err
		}
	}

	zone.dnssec = config
	zone.signed = nil

	err = s.commitZone(id, zone, Event{Kind: "replace"})
	if err != nil {
		// A remote enable may already have succeeded. Report it explicitly; a GET
		// to Cloudflare remains the source of truth, and retrying is idempotent.
		return DNSSECDetails{}, fmt.Errorf("persist DNSSEC configuration: %w", err)
	}

	if config.Provider == "cloudflare" {
		remoteDetails.Configured = config.Enabled
		remoteDetails.Nameservers = config.Nameservers

		return remoteDetails, nil
	}

	return config.details(), nil
}

func (c *DNSSECConfig) generateKey(name string, algorithm uint8) error {
	c.key = &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: DNSSECTTL},
		Flags:     257,
		Protocol:  3,
		Algorithm: algorithm,
	}

	signer, encoded, err := dnssec.GenerateKey(c.key)
	if err != nil {
		return err
	}

	c.signer = signer
	c.DNSKEY = strings.ReplaceAll(c.key.String(), "\t", " ")
	c.PrivateKey = encoded

	return nil
}

func (c *DNSSECConfig) loadKey(name string) error {
	record, err := dns.NewRR(c.DNSKEY)
	if err != nil {
		return err
	}

	key, ok := record.(*dns.DNSKEY)
	if !ok || key.Hdr.Name != dns.Fqdn(name) || key.Flags != 257 || key.Protocol != 3 || !dnssec.SupportedAlgorithm(key.Algorithm) {
		return errors.New("invalid signing DNSKEY")
	}

	signer, err := dnssec.LoadKey(key, c.PrivateKey)
	if err != nil {
		return err
	}

	c.key = key
	c.signer = signer

	return nil
}

func (c *DNSSECConfig) details() DNSSECDetails {
	details := DNSSECDetails{
		Configured:  c.Enabled,
		Enabled:     c.Enabled,
		Provider:    c.Provider,
		Status:      "disabled",
		Nameservers: c.Nameservers,
	}

	if c.Enabled {
		details.Status = "signing"
	}

	if c.key != nil && c.Provider == "plat" {
		delegation := c.key.ToDS(dns.SHA256)

		details.DSRecord = delegation.String()
		details.Digest = delegation.Digest
		details.DigestType = "2"
		details.Algorithm = strconv.Itoa(int(c.key.Algorithm))
		details.PublicKey = c.key.PublicKey
		details.KeyTag = c.key.KeyTag()
		details.Flags = c.key.Flags
		details.Protocol = c.key.Protocol
		details.DNSKEYRecord = c.key.String()
	}

	return details
}

func (z *Zone) nextSerial() uint32 {
	return max(z.serial+1, uint32(time.Now().Unix()))
}

func (z *Zone) validateSignedChange(record *Record, removed string, localAutoTTL uint32) error {
	if z.dnssec == nil || !z.dnssec.Enabled || z.dnssec.Provider != "plat" {
		return nil
	}

	records := make(map[string]*Record, len(z.Records)+1)

	for id, existing := range z.Records {
		if id != removed && (record == nil || id != record.ID) {
			records[id] = existing
		}
	}

	if record != nil {
		records[record.ID] = record
	}

	_, err := buildSignedZone(z.Name, records, z.dnssec, z.nextSerial(), time.Now(), localAutoTTL)
	return err
}

func normalizeNameservers(nameservers []string) ([]string, error) {
	normalized := make([]string, 0, len(nameservers))
	seen := make(map[string]bool, len(nameservers))

	for _, name := range nameservers {
		name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
		if !validDNSName(name) {
			return nil, fmt.Errorf("invalid nameserver %q", name)
		}

		if !seen[name] {
			normalized = append(normalized, dns.Fqdn(name))

			seen[name] = true
		}
	}

	return normalized, nil
}

func buildSignedZone(name string, records map[string]*Record, config *DNSSECConfig, serial uint32, now time.Time, localAutoTTL uint32) (*SignedZone, error) {
	settings := dnssec.Config{
		Nameservers: config.Nameservers,
		Key:         config.key,
		Signer:      config.signer,
	}

	return dnssec.BuildZone(name, records, &settings, serial, now, localAutoTTL)
}
