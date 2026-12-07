package storage

import (
	"errors"
	"plat/internal/acme"
	"strconv"
	"strings"
	"time"
)

// ACME leases are master-only metadata, committed atomically with their TXT records.
type acmeLease struct {
	Owner     string    `yaml:"owner"`
	Key       string    `yaml:"key"`
	Name      string    `yaml:"name"`
	Value     string    `yaml:"value"`
	ExpiresAt time.Time `yaml:"expires_at"`
}

var (
	ErrACMEForbidden = errors.New("challenge is not permitted for this credential")
	ErrACMEConflict  = errors.New("challenge conflicts with existing DNS state or idempotency key")
	ErrACMEZone      = errors.New("challenge requires a locally hosted authoritative zone")
	ErrACMELimit     = errors.New("too many active challenges for this credential")
)

func (s *Storage) CreateACMEChallenge(credential *acme.Credential, key string, request acme.Request, now time.Time) (acme.Challenge, error) {
	s.commitMu.Lock()
	defer s.commitMu.Unlock()

	err := request.Validate()
	if err != nil {
		return acme.Challenge{}, err
	}

	if !acme.ValidID(key) || !credential.Allows(request.Name) {
		return acme.Challenge{}, ErrACMEForbidden
	}

	err = s.expireACMELocked(now)
	if err != nil {
		return acme.Challenge{}, err
	}

	var (
		selected *Zone
		count    int
	)

	for _, zone := range s.zones {
		if zone.MatchesName(request.Name) && (selected == nil || len(zone.Name) > len(selected.Name)) {
			selected = zone
		}

		for id, lease := range zone.acme {
			if lease.Owner != credential.ID {
				continue
			}

			count++

			if lease.Key != key {
				continue
			}

			if lease.Name != request.Name || lease.Value != request.Value || !lease.matches(zone.Records[id]) {
				return acme.Challenge{}, ErrACMEConflict
			}

			return acme.Challenge{ID: id, ExpiresAt: lease.ExpiresAt}, nil
		}
	}

	if selected == nil || !selected.IsLocal() {
		return acme.Challenge{}, ErrACMEZone
	}

	if count >= acme.MaxChallenges {
		return acme.Challenge{}, ErrACMELimit
	}

	for _, record := range selected.Records {
		name := acme.NormalizeName(record.GetFullName())
		same := name == request.Name
		ancestor := strings.HasSuffix(request.Name, "."+name)

		alias := same && record.Type == "CNAME" || ancestor && record.Type == "DNAME"
		delegation := (same || ancestor) && record.Type == "NS" && name != selected.Name

		if alias || delegation {
			return acme.Challenge{}, ErrACMEConflict
		}
	}

	id := "local-" + randomID()

	lease := acmeLease{
		Owner:     credential.ID,
		Key:       key,
		Name:      request.Name,
		Value:     request.Value,
		ExpiresAt: now.Add(acme.Lifetime),
	}

	record := &Record{
		ID:      id,
		Type:    "TXT",
		Name:    strings.TrimSuffix(request.Name, "."+selected.Name),
		Content: strconv.Quote(request.Value),
		TTL:     60,
	}

	if request.Name == selected.Name {
		record.Name = "@"
	}

	zone := cloneZone(selected)
	if zone.acme == nil {
		zone.acme = make(map[string]acmeLease)
	}

	zone.acme[id] = lease

	// setRecordLocked accepts a supplied local ID only when it already belongs to the clone.
	zone.Records[id] = record

	err = s.setRecordLocked(zone.ID, zone, record)
	if err != nil {
		return acme.Challenge{}, err
	}

	return acme.Challenge{ID: id, ExpiresAt: lease.ExpiresAt}, nil
}

func (s *Storage) DeleteACMEChallenge(credential *acme.Credential, id string) error {
	s.commitMu.Lock()
	defer s.commitMu.Unlock()

	for _, current := range s.zones {
		lease, exists := current.acme[id]
		if !exists {
			continue
		}

		if lease.Owner != credential.ID || !credential.Allows(lease.Name) {
			return ErrACMEForbidden
		}

		zone := cloneZone(current)
		removeACMELease(zone, id, lease)

		return s.commitZone(zone.ID, zone, Event{Kind: "replace"})
	}

	return nil
}

func (s *Storage) ExpireACMEChallenges(now time.Time) error {
	s.commitMu.Lock()
	defer s.commitMu.Unlock()

	return s.expireACMELocked(now)
}

func (s *Storage) expireACMELocked(now time.Time) error {
	for _, current := range s.zones {
		var zone *Zone

		for id, lease := range current.acme {
			if now.Before(lease.ExpiresAt) {
				continue
			}

			if zone == nil {
				zone = cloneZone(current)
			}

			removeACMELease(zone, id, lease)
		}

		if zone == nil {
			continue
		}

		err := s.commitZone(zone.ID, zone, Event{Kind: "replace"})
		if err != nil {
			return err
		}
	}

	return nil
}

func (lease acmeLease) matches(record *Record) bool {
	return record != nil && record.Type == "TXT" && acme.NormalizeName(record.GetFullName()) == lease.Name && record.Content == strconv.Quote(lease.Value)
}

func removeACMELease(zone *Zone, id string, lease acmeLease) {
	// An administrator may have repurposed the record since the challenge was created.
	if lease.matches(zone.Records[id]) {
		delete(zone.Records, id)

		zone.serial = zone.nextSerial()
		zone.signed = nil
	}

	delete(zone.acme, id)
}
