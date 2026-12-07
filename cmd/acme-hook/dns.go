package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"plat/internal/acme"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

type dnsChecker struct {
	resolver string
}

type nameserver struct {
	name      string
	addresses []string
}

func (checker dnsChecker) prepare(ctx context.Context, name string) ([]nameserver, time.Duration, error) {
	names, err := checker.discover(ctx, name)
	if err != nil {
		return nil, 0, err
	}

	servers := make([]nameserver, 0, len(names))

	var lifetime time.Duration

	for _, hostname := range names {
		addresses, err := checker.addresses(ctx, hostname)
		if err != nil {
			return nil, 0, err
		}

		server := nameserver{name: hostname, addresses: addresses}

		response, err := authoritativeQuery(ctx, server, name, "")
		if err != nil {
			return nil, 0, err
		}

		lifetime = max(lifetime, cacheLifetime(response))
		servers = append(servers, server)
	}

	response, err := queryDNS(ctx, checker.resolver, name, dns.TypeTXT, true)
	if err != nil {
		return nil, 0, err
	}

	err = checkTXTResponse(response, name)
	if err != nil {
		return nil, 0, err
	}

	return servers, max(lifetime, cacheLifetime(response)), nil
}

func (checker dnsChecker) discover(ctx context.Context, name string) ([]string, error) {
	for candidate := dns.Fqdn(name); candidate != "."; {
		response, err := queryDNS(ctx, checker.resolver, candidate, dns.TypeNS, true)
		if err != nil {
			return nil, err
		}

		names := make([]string, 0, len(response.Answer))

		for _, record := range response.Answer {
			if _, alias := record.(*dns.CNAME); alias {
				return nil, errors.New("CNAME challenge delegation is not supported; host the challenge directly in plat")
			}

			if record, okay := record.(*dns.NS); okay && strings.EqualFold(record.Hdr.Name, candidate) {
				names = append(names, strings.ToLower(record.Ns))
			}
		}

		if len(names) > 0 {
			slices.Sort(names)

			return slices.Compact(names), nil
		}

		_, remainder, _ := strings.Cut(strings.TrimSuffix(candidate, "."), ".")
		candidate = dns.Fqdn(remainder)
	}

	return nil, fmt.Errorf("no public authoritative nameservers found for %s", name)
}

func (checker dnsChecker) addresses(ctx context.Context, hostname string) ([]string, error) {
	addresses := make([]string, 0, 4)
	types := [...]uint16{dns.TypeA, dns.TypeAAAA}

	for _, kind := range types {
		response, err := queryDNS(ctx, checker.resolver, hostname, kind, true)
		if err != nil {
			continue
		}

		for _, record := range response.Answer {
			switch record := record.(type) {
			case *dns.A:
				addresses = append(addresses, net.JoinHostPort(record.A.String(), "53"))
			case *dns.AAAA:
				addresses = append(addresses, net.JoinHostPort(record.AAAA.String(), "53"))
			}
		}
	}

	if len(addresses) == 0 {
		return nil, fmt.Errorf("no public IP addresses found for nameserver %s", hostname)
	}

	return addresses, nil
}

func (checker dnsChecker) wait(ctx context.Context, servers []nameserver, request acme.Request, lifetime time.Duration) error {
	var (
		readySince time.Time
		lastError  error
	)

	for {
		lastError = authoritativeVisible(ctx, servers, request)
		if lastError != nil {
			readySince = time.Time{}
		} else if readySince.IsZero() {
			// A cache can fetch the old answer from a lagging slave until every server is ready.
			readySince = time.Now()
		}

		if !readySince.IsZero() && time.Since(readySince) >= lifetime {
			lastError = checker.visible(ctx, request)
			if lastError == nil {
				return nil
			}
		}

		err := waitContext(ctx, 5*time.Second)
		if err != nil {
			if lastError != nil {
				return fmt.Errorf("DNS propagation timed out or was interrupted: %w (last check: %v)", err, lastError)
			}

			return fmt.Errorf("waiting for previous DNS caches to expire: %w", err)
		}
	}
}

func (checker dnsChecker) visible(ctx context.Context, request acme.Request) error {
	response, err := queryDNS(ctx, checker.resolver, request.Name, dns.TypeTXT, true)
	if err != nil {
		return err
	}

	err = checkTXTResponse(response, request.Name)
	if err != nil {
		return err
	}

	if !containsTXT(response, request.Name, request.Value) {
		return errors.New("public recursive resolver does not serve the challenge yet")
	}

	return nil
}

func authoritativeQuery(ctx context.Context, server nameserver, name, value string) (*dns.Msg, error) {
	var (
		lastError error
		answer    *dns.Msg
	)

	for _, address := range server.addresses {
		response, err := queryDNS(ctx, address, name, dns.TypeTXT, false)
		if err != nil {
			lastError = err

			continue
		}

		if !response.Authoritative {
			return nil, fmt.Errorf("nameserver %s is not authoritative for %s", server.name, name)
		}

		err = checkTXTResponse(response, name)
		if err != nil {
			return nil, fmt.Errorf("nameserver %s: %w", server.name, err)
		}

		if value != "" && !containsTXT(response, name, value) {
			return nil, fmt.Errorf("nameserver %s does not serve the challenge yet", server.name)
		}

		if answer == nil || cacheLifetime(response) > cacheLifetime(answer) {
			answer = response
		}
	}

	// An IPv4-only hook host can still verify each nameserver through its reachable addresses.
	if answer != nil {
		return answer, nil
	}

	return nil, fmt.Errorf("cannot query nameserver %s: %w", server.name, lastError)
}

func authoritativeVisible(ctx context.Context, servers []nameserver, request acme.Request) error {
	for _, server := range servers {
		_, err := authoritativeQuery(ctx, server, request.Name, request.Value)
		if err != nil {
			return err
		}
	}

	return nil
}

func queryDNS(ctx context.Context, address, name string, kind uint16, recursive bool) (*dns.Msg, error) {
	request := new(dns.Msg)
	request.SetQuestion(dns.Fqdn(name), kind)
	request.RecursionDesired = recursive
	request.SetEdns0(1232, false)

	client := dns.Client{Timeout: 3 * time.Second}

	response, _, err := client.ExchangeContext(ctx, request, address)
	if err != nil {
		return nil, err
	}

	if response.Truncated {
		client.Net = "tcp"

		response, _, err = client.ExchangeContext(ctx, request, address)
		if err != nil {
			return nil, err
		}
	}

	if response.Truncated || response.Rcode != dns.RcodeSuccess && response.Rcode != dns.RcodeNameError {
		return nil, fmt.Errorf("DNS query to %s for %s failed: %s", address, name, dns.RcodeToString[response.Rcode])
	}

	return response, nil
}

func checkTXTResponse(response *dns.Msg, name string) error {
	for _, record := range response.Answer {
		if _, alias := record.(*dns.CNAME); alias {
			return fmt.Errorf("CNAME challenge delegation is not supported for %s", name)
		}
	}

	return nil
}

func containsTXT(response *dns.Msg, name, value string) bool {
	for _, record := range response.Answer {
		if record, okay := record.(*dns.TXT); okay && strings.EqualFold(record.Hdr.Name, dns.Fqdn(name)) && strings.Join(record.Txt, "") == value {
			return true
		}
	}

	return false
}

func cacheLifetime(response *dns.Msg) time.Duration {
	var seconds uint32

	for _, record := range response.Answer {
		seconds = max(seconds, record.Header().Ttl)
	}

	for _, record := range response.Ns {
		if record, okay := record.(*dns.SOA); okay {
			seconds = max(seconds, min(record.Hdr.Ttl, record.Minttl))
		}
	}

	return time.Duration(seconds) * time.Second
}
