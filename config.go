package main

import (
	"fmt"
	"net"
	"os"
	"plat/internal/acme"
	"plat/internal/dnsserver"
	"plat/internal/replication"
	"strconv"
	"strings"

	"github.com/goccy/go-yaml"
)

type ConfigServer struct {
	Port  int    `yaml:"port"`
	Token string `yaml:"token"`
}

type ConfigCloudflare struct {
	Token string `yaml:"token"`
}

type ConfigDNS struct {
	dnsserver.Config `yaml:",inline"`
	Domain           string `yaml:"domain"`
}

type Config struct {
	Debug bool `yaml:"debug"`

	Server     ConfigServer             `yaml:"server"`
	Cloudflare ConfigCloudflare         `yaml:"cloudflare"`
	DNS        ConfigDNS                `yaml:"dns"`
	Cluster    replication.MasterConfig `yaml:"cluster,omitempty"`
	ACME       acme.Config              `yaml:"acme,omitempty"`
}

func (c *Config) Validate() error {
	// server
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return fmt.Errorf("server.port must be 1-65535, got %d", c.Server.Port)
	}

	if c.Server.Token == "" {
		return fmt.Errorf("server.token is empty")
	}

	// dns
	err := c.DNS.Validate()
	if err != nil {
		return err
	}

	if c.DNS.Domain != "" {
		domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(c.DNS.Domain), "."))
		if !validDNSDomain(domain) {
			return fmt.Errorf("dns.domain %q must be a hostname without a scheme, port or path", c.DNS.Domain)
		}

		c.DNS.Domain = domain
	}

	if c.DNS.Enabled {
		if c.DNS.Port < 1 || c.DNS.Port > 65535 {
			return fmt.Errorf("dns.port must be 1-65535, got %d", c.DNS.Port)
		}

		if c.DNS.FallbackIP != "" {
			host, portStr, err := net.SplitHostPort(c.DNS.FallbackIP)
			if err != nil {
				ip := net.ParseIP(c.DNS.FallbackIP)
				if ip == nil {
					return fmt.Errorf("dns.fallback %q is not a valid IP address", c.DNS.FallbackIP)
				}

				c.DNS.FallbackIP = net.JoinHostPort(c.DNS.FallbackIP, "53")
			} else {
				ip := net.ParseIP(host)
				if ip == nil {
					return fmt.Errorf("dns.fallback host %q is not a valid IP address", host)
				}

				port, err := strconv.Atoi(portStr)
				if err != nil || port < 1 || port > 65535 {
					return fmt.Errorf("dns.fallback has an invalid port %q", portStr)
				}
			}
		}
	}

	return c.ACME.Validate()
}

func (c *Config) Addr() string {
	return fmt.Sprintf(":%d", c.Server.Port)
}

func (e *Config) Store() error {
	def := NewDefaultConfig()

	comments := yaml.CommentMap{
		"$.debug": {yaml.HeadComment(" enable verbose logging and diagnostics"), yaml.FootComment()},

		"$.server":       {yaml.FootComment()},
		"$.server.port":  {yaml.HeadComment(fmt.Sprintf(" port to run plat on (default: %v)", def.Server.Port))},
		"$.server.token": {yaml.HeadComment(fmt.Sprintf(" token for authentication, (default: %q)", def.Server.Token))},

		"$.cloudflare":       {yaml.FootComment()},
		"$.cloudflare.token": {yaml.HeadComment(" optional cloudflare api token; leave empty to run plat on its own")},

		"$.dns.enabled":         {yaml.HeadComment(fmt.Sprintf(" enable built-in dns server (default: %v)", def.DNS.Enabled))},
		"$.dns.port":            {yaml.HeadComment(fmt.Sprintf(" dns server port (default: %v)", def.DNS.Port))},
		"$.dns.allow_any_query": {yaml.HeadComment(" allow ANY queries; disabled by default to limit amplification")},
		"$.dns.local_auto_ttl":  {yaml.HeadComment(fmt.Sprintf(" local TTL in seconds for records set to auto (default: %v)", def.DNS.LocalAutoTTL))},
		"$.dns.domain":          {yaml.HeadComment(" optional hostname reserved for DoH; all other HTTP requests on this host are rejected")},
		"$.dns.fallback_ip":     {yaml.HeadComment(fmt.Sprintf(" optional ip fallback resolver for unknown queries (default: %q)", def.DNS.FallbackIP))},
		"$.dns.fallback_https":  {yaml.HeadComment(fmt.Sprintf(" optional DoH (DNS-over-HTTPS) fallback resolver (default: %q)", def.DNS.FallbackHTTPS))},
	}

	file, err := OpenFileForWriting("config.yml")
	if err != nil {
		return err
	}

	defer file.Close()

	return yaml.NewEncoder(file, yaml.WithComment(comments)).Encode(e)
}

func NewDefaultConfig() Config {
	return Config{
		Server: ConfigServer{
			Port:  8080,
			Token: "p4$$w0rd",
		},
		DNS: ConfigDNS{
			Config: dnsserver.Config{
				Enabled:       true,
				Port:          531,
				LocalAutoTTL:  dnsserver.DefaultLocalAutoTTL,
				FallbackIP:    "9.9.9.9",
				FallbackHTTPS: "https://dns.quad9.net/dns-query",
			},
		},
	}
}

func LoadConfig() (*Config, error) {
	cfg := NewDefaultConfig()

	file, err := OpenFileForReading("config.yml")
	if os.IsNotExist(err) {
		file.Close()

		err = cfg.Store()
		if err != nil {
			return nil, err
		}
	} else {
		if err != nil {
			return nil, err
		}

		defer file.Close()

		err = yaml.NewDecoder(file).Decode(&cfg)
		if err != nil {
			return nil, err
		}
	}

	err = cfg.Validate()
	if err != nil {
		return nil, err
	}

	return &cfg, nil
}

func validDNSDomain(domain string) bool {
	if domain == "" || len(domain) > 253 {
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
