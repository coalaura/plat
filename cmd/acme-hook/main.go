package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/signal"
	"plat/internal/acme"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/goccy/go-yaml"
)

type hookConfig struct {
	URL                string `yaml:"url"`
	Token              string `yaml:"token"`
	Resolver           string `yaml:"resolver"`
	PropagationTimeout string `yaml:"propagation_timeout"`
	timeout            time.Duration
}

var Version = "dev"

func main() {
	err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) < 2 {
		return errors.New("usage: plat-acme-hook auth|cleanup [-config /etc/plat-acme.yml], keygen, or --version")
	}

	command := os.Args[1]

	switch command {
	case "--version", "-v":
		fmt.Println(Version)

		return nil
	case "keygen":
		return generateCredential()
	case "auth", "cleanup":
	default:
		return fmt.Errorf("unknown command %q", command)
	}

	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	path := flags.String("config", "/etc/plat-acme.yml", "hook credentials file")

	err := flags.Parse(os.Args[2:])
	if err != nil {
		return err
	}

	if flags.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}

	config, err := loadHookConfig(*path)
	if err != nil {
		return err
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	client := newAPIClient(config)

	if command == "cleanup" {
		id := strings.TrimSpace(os.Getenv("CERTBOT_AUTH_OUTPUT"))
		if id == "" {
			return nil
		}

		if !acme.ValidID(id) {
			return errors.New("invalid CERTBOT_AUTH_OUTPUT challenge ID")
		}

		return client.remove(ctx, id)
	}

	return authenticateChallenge(ctx, config, client)
}

func authenticateChallenge(ctx context.Context, config hookConfig, client *apiClient) error {
	domain := strings.TrimPrefix(acme.NormalizeName(os.Getenv("CERTBOT_DOMAIN")), "*.")

	request := acme.Request{
		Name:  "_acme-challenge." + domain,
		Value: os.Getenv("CERTBOT_VALIDATION"),
	}

	err := request.Validate()
	if err != nil {
		return fmt.Errorf("certbot environment: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, config.timeout)
	defer cancel()

	checker := dnsChecker{resolver: config.Resolver}

	servers, cacheLifetime, err := checker.prepare(ctx, request.Name)
	if err != nil {
		return err
	}

	challenge, err := client.create(ctx, request)
	if err != nil {
		return err
	}

	// Certbot cannot pass an ID to cleanup when an interrupted auth hook produced no stdout.
	defer func() {
		if err == nil {
			return
		}

		cleanupContext, stop := context.WithTimeout(context.Background(), 30*time.Second)
		defer stop()

		cleanupErr := client.remove(cleanupContext, challenge.ID)
		if cleanupErr != nil {
			fmt.Fprintf(os.Stderr, "cleanup failed; challenge %s will expire: %v\n", challenge.ID, cleanupErr)
		}
	}()

	fmt.Fprintf(os.Stderr, "Waiting for %s on %d authoritative nameservers (previous cache lifetime: %s)\n", request.Name, len(servers), cacheLifetime)

	err = checker.wait(ctx, servers, request, cacheLifetime)
	if err != nil {
		return err
	}

	_, err = fmt.Fprintln(os.Stdout, challenge.ID)

	return err
}

func loadHookConfig(path string) (hookConfig, error) {
	config := hookConfig{
		Resolver:           "9.9.9.9:53",
		PropagationTimeout: "2h",
	}

	file, err := os.Open(path)
	if err != nil {
		return config, err
	}

	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return config, err
	}

	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return config, errors.New("hook credentials file must not be accessible to group or other users (chmod 600)")
	}

	err = yaml.NewDecoder(file, yaml.Strict()).Decode(&config)
	if err != nil {
		return config, err
	}

	address, err := url.Parse(config.URL)
	if err != nil || address.Host == "" || address.User != nil || address.RawQuery != "" || address.Fragment != "" {
		return config, errors.New("url must be an HTTPS base URL without credentials, query or fragment")
	}

	if address.Scheme != "https" {
		return config, errors.New("hook API requires HTTPS")
	}

	if len(config.Token) < 32 || len(config.Token) > 256 || strings.ContainsAny(config.Token, "\r\n") {
		return config, errors.New("token must contain 32-256 characters without newlines")
	}

	host, port, err := net.SplitHostPort(config.Resolver)
	if err != nil || net.ParseIP(host) == nil || port != "53" {
		return config, errors.New("resolver must be a public recursive resolver IP with port 53")
	}

	config.timeout, err = time.ParseDuration(config.PropagationTimeout)
	if err != nil || config.timeout <= 0 || config.timeout > 12*time.Hour {
		return config, errors.New("propagation_timeout must be a positive duration of at most 12h")
	}

	return config, nil
}

func generateCredential() error {
	var random [32]byte

	_, err := rand.Read(random[:])
	if err != nil {
		return err
	}

	token := hex.EncodeToString(random[:])
	digest := sha256.Sum256([]byte(token))
	_, err = fmt.Fprintf(os.Stdout, "token: %s\ntoken_sha256: %x\n", token, digest)

	return err
}
