package dnsserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/coalaura/plain"
	"github.com/miekg/dns"
)

const (
	dohTimeout          = 8 * time.Second
	DefaultLocalAutoTTL = 600
)

type Config struct {
	Enabled       bool   `yaml:"enabled"`
	Port          int    `yaml:"port"`
	AllowANYQuery bool   `yaml:"allow_any_query"`
	LocalAutoTTL  uint32 `yaml:"local_auto_ttl"`
	FallbackIP    string `yaml:"fallback_ip"`
	FallbackHTTPS string `yaml:"fallback_https"`
}

type Storage interface {
	LookupDNS(*dns.Msg) (*dns.Msg, bool, error)
}

type DNSServer struct {
	udp    *dns.Server
	tcp    *dns.Server
	errors chan error

	storage   Storage
	localHost localHost
	allowANY  bool
	forward   forwardState

	fallbackIP string
	dnsClient  *dns.Client

	fallbackHTTPS string
	httpClient    *http.Client
}

type DoHRequest struct {
	ctx  context.Context
	body []byte
	peer netip.Addr
}

var log = plain.New(plain.WithDate(plain.RFC3339Local))

func (c Config) Validate() error {
	if c.LocalAutoTTL > 1<<31-1 {
		return fmt.Errorf("dns.local_auto_ttl must be 0-2147483647 seconds, got %d", c.LocalAutoTTL)
	}

	return nil
}

func NewDoHHTTPClient() *http.Client {
	return &http.Client{
		Timeout: dohTimeout,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   4 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			MaxIdleConnsPerHost:   100,
			IdleConnTimeout:       10 * time.Second,
			TLSHandshakeTimeout:   4 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
		},
	}
}

func NewDoHRequest(r *http.Request) (*DoHRequest, error) {
	var (
		body []byte
		err  error
	)

	switch r.Method {
	case http.MethodGet:
		dnsParam := r.URL.Query().Get("dns")
		if dnsParam == "" {
			return nil, nil
		}

		body, err = base64.RawURLEncoding.DecodeString(strings.TrimSuffix(dnsParam, "="))
		if err != nil {
			body, err = base64.URLEncoding.DecodeString(dnsParam)
			if err != nil {
				return nil, errors.New("invalid base64 config")
			}
		}
	case http.MethodPost:
		if r.Header.Get("Content-Type") != "application/dns-message" {
			return nil, nil
		}

		body, err = io.ReadAll(r.Body)
		if err != nil {
			return nil, errors.New("failed to read request body")
		}
	default:
		return nil, nil
	}

	return &DoHRequest{
		ctx:  r.Context(),
		body: body,
		peer: directHTTPPeer(r),
	}, nil
}

func NewDNSServer(config Config, storage Storage) *DNSServer {
	addr := fmt.Sprintf(":%d", config.Port)

	server := &DNSServer{
		storage:   storage,
		localHost: newLocalHost(),
		allowANY:  config.AllowANYQuery,
		errors:    make(chan error, 2),

		fallbackIP: config.FallbackIP,
		dnsClient:  new(dns.Client),

		fallbackHTTPS: config.FallbackHTTPS,
		httpClient:    NewDoHHTTPClient(),
	}

	server.udp = &dns.Server{
		Addr:    addr,
		Net:     "udp",
		Handler: dns.HandlerFunc(server.HandleDNSMessage),
	}

	server.tcp = &dns.Server{
		Addr:    addr,
		Net:     "tcp",
		Handler: dns.HandlerFunc(server.HandleDNSMessage),
	}

	log.Printf("DNS server listening on %s\n", addr)

	go server.serve(server.udp)
	go server.serve(server.tcp)

	return server
}

func (r *DoHRequest) Unpack() (*dns.Msg, error) {
	msg := new(dns.Msg)

	err := msg.Unpack(r.body)
	if err != nil {
		return nil, err
	}

	return msg, nil
}

func (s *DNSServer) Close() {
	s.forward.close()

	if s.udp != nil {
		s.udp.Shutdown()
	}

	if s.tcp != nil {
		s.tcp.Shutdown()
	}
}

func (s *DNSServer) Errors() <-chan error {
	return s.errors
}

func (s *DNSServer) serve(server *dns.Server) {
	err := server.ListenAndServe()
	if err != nil {
		s.errors <- fmt.Errorf("DNS %s: %w", server.Net, err)
	}
}

func (s *DNSServer) ProcessQuery(ctx context.Context, r *dns.Msg, peer netip.Addr) *dns.Msg {
	msg := new(dns.Msg)

	msg.SetReply(r)

	msg.Compress = true
	msg.Authoritative = true

	if s.fallbackIP != "" || s.fallbackHTTPS != "" {
		msg.RecursionAvailable = true
	}

	if len(r.Question) == 0 {
		msg.Rcode = dns.RcodeFormatError

		return msg
	}

	if len(r.Question) != 1 || r.Opcode != dns.OpcodeQuery {
		msg.Rcode = dns.RcodeNotImplemented

		return msg
	}

	if r.Question[0].Qclass != dns.ClassINET {
		msg.Rcode = dns.RcodeRefused

		return msg
	}

	option := r.IsEdns0()
	if option != nil && option.Version() != 0 {
		msg.SetEdns0(1232, option.Do())

		msg.Rcode = dns.RcodeBadVers

		return msg
	}

	if r.Question[0].Qtype == dns.TypeANY && !s.allowANY {
		msg.Authoritative = false
		msg.Rcode = dns.RcodeRefused

		return msg
	}

	if s.localHost.answer(r, msg, peer) {
		return msg
	}

	local, zoneMatched, err := s.storage.LookupDNS(r)
	if zoneMatched {
		if err != nil {
			log.Warnf("DNS authoritative response failed: %v\n", err)

			msg.Rcode = dns.RcodeServerFailure

			return msg
		}

		return local
	}

	msg.Authoritative = false

	if s.fallbackIP != "" || s.fallbackHTTPS != "" {
		in, err := s.forwardQuery(ctx, r)
		if err == nil {
			return in
		}

		msg.Rcode = dns.RcodeServerFailure
	} else {
		msg.Rcode = dns.RcodeNameError
	}

	return msg
}

func (s *DNSServer) HandleDNSMessage(w dns.ResponseWriter, r *dns.Msg) {
	resp := s.ProcessQuery(context.Background(), r, dnsPeer(w.RemoteAddr()))

	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		size := 512

		option := r.IsEdns0()
		if option != nil {
			size = int(min(max(option.UDPSize(), 512), 1232))
		}

		resp.Truncate(size)
	}

	w.WriteMsg(resp)
}

func (s *DNSServer) HandleDoH(w http.ResponseWriter, r *DoHRequest) {
	msg, err := r.Unpack()
	if err != nil {
		http.Error(w, "failed to unpack dns response", http.StatusBadRequest)

		return
	}

	resp := s.ProcessQuery(r.ctx, msg, r.peer)

	resp.Id = 0

	respBytes, err := resp.Pack()
	if err != nil {
		http.Error(w, "failed to pack dns response", http.StatusInternalServerError)

		return
	}

	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.WriteHeader(http.StatusOK)

	w.Write(respBytes)
}

func (s *DNSServer) ExchangeDoH(ctx context.Context, r *dns.Msg) (*dns.Msg, error) {
	// Bound the entire exchange, including retries and body reads, to one budget.
	ctx, cancel := context.WithTimeout(ctx, dohTimeout)
	defer cancel()

	reqBytes, err := r.Pack()
	if err != nil {
		return nil, fmt.Errorf("failed to pack dns query: %w", err)
	}

	var resp *http.Response

	for i := range 3 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		var req *http.Request

		if len(reqBytes) <= 512 {
			b64 := base64.RawURLEncoding.EncodeToString(reqBytes)

			sep := "?"

			if strings.Contains(s.fallbackHTTPS, "?") {
				sep = "&"
			}

			url := s.fallbackHTTPS + sep + "dns=" + b64

			req, err = http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		} else {
			req, err = http.NewRequestWithContext(ctx, http.MethodPost, s.fallbackHTTPS, bytes.NewReader(reqBytes))
		}

		if err != nil {
			return nil, fmt.Errorf("failed to create DoH request: %w", err)
		}

		if req.Method == http.MethodPost {
			req.Header.Set("Content-Type", "application/dns-message")
		}

		req.Header.Set("Accept", "application/dns-message")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) PlatDNS/1.0")

		resp, err = s.httpClient.Do(req)
		if err == nil {
			break
		}

		if i < 2 {
			timer := time.NewTimer(50 * time.Millisecond)

			select {
			case <-ctx.Done():
				timer.Stop()

				return nil, ctx.Err()
			case <-timer.C:
			}

			continue
		}

		return nil, fmt.Errorf("DoH exchange failed after retry: %w", err)
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH responder returned status: %s", resp.Status)
	}

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read DoH response body: %w", err)
	}

	if len(respBytes) > dns.MaxMsgSize {
		return nil, errors.New("DoH response exceeds maximum DNS message size")
	}

	respMsg := new(dns.Msg)

	err = respMsg.Unpack(respBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to unpack DoH response: %w", err)
	}

	return respMsg, nil
}

func dnsPeer(address net.Addr) netip.Addr {
	if peer, ok := address.(*net.UDPAddr); ok {
		return peer.AddrPort().Addr()
	}

	if peer, ok := address.(*net.TCPAddr); ok {
		return peer.AddrPort().Addr()
	}

	return netip.Addr{}
}

func directHTTPPeer(request *http.Request) netip.Addr {
	// A local proxy is not proof that its client is local. Forwarding headers
	// only disable the override; their values never establish local origin.
	for name := range request.Header {
		if strings.EqualFold(name, "Forwarded") || strings.EqualFold(name, "X-Real-IP") || strings.EqualFold(name, "Via") {
			return netip.Addr{}
		}

		if len(name) >= len("X-Forwarded-") && strings.EqualFold(name[:len("X-Forwarded-")], "X-Forwarded-") {
			return netip.Addr{}
		}
	}

	peer, err := netip.ParseAddrPort(request.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}

	return peer.Addr()
}
