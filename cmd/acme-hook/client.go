package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"plat/internal/acme"
	"strings"
	"time"
)

type apiClient struct {
	address string
	token   string
	http    *http.Client
}

func (client *apiClient) create(ctx context.Context, challenge acme.Request) (acme.Challenge, error) {
	var (
		result acme.Challenge
		random [16]byte
	)

	_, err := rand.Read(random[:])
	if err != nil {
		return result, err
	}

	key := hex.EncodeToString(random[:])

	body, err := json.Marshal(challenge)
	if err != nil {
		return result, err
	}

	response, err := client.do(ctx, http.MethodPost, acme.ChallengePath, key, body)
	if err != nil {
		return result, err
	}

	err = json.Unmarshal(response, &result)
	if err != nil || !acme.ValidID(result.ID) || !result.ExpiresAt.After(time.Now()) {
		return result, errors.New("invalid challenge response from plat")
	}

	return result, nil
}

func (client *apiClient) remove(ctx context.Context, id string) error {
	_, err := client.do(ctx, http.MethodDelete, acme.ChallengePath+"/"+id, "", nil)

	return err
}

func (client *apiClient) do(ctx context.Context, method, path, key string, body []byte) ([]byte, error) {
	var lastError error

	for attempt := range 3 {
		if attempt > 0 {
			err := waitContext(ctx, time.Second)
			if err != nil {
				return nil, err
			}
		}

		request, err := http.NewRequestWithContext(ctx, method, client.address+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}

		request.Header.Set("Authorization", "Bearer "+client.token)

		if body != nil {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Idempotency-Key", key)
		}

		response, err := client.http.Do(request)
		if err != nil {
			lastError = err

			continue
		}

		data, err := io.ReadAll(io.LimitReader(response.Body, 8193))
		response.Body.Close()

		if err != nil {
			lastError = err

			continue
		}

		if len(data) > 8192 {
			return nil, errors.New("oversized response from plat")
		}

		if response.StatusCode >= 200 && response.StatusCode < 300 {
			return data, nil
		}

		lastError = fmt.Errorf("plat API returned HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(data)))

		if response.StatusCode < 500 && response.StatusCode != http.StatusTooManyRequests {
			return nil, lastError
		}
	}

	return nil, lastError
}

func newAPIClient(config hookConfig) *apiClient {
	return &apiClient{
		address: strings.TrimRight(config.URL, "/"),
		token:   config.Token,
		http: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(request *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func waitContext(ctx context.Context, duration time.Duration) error {
	timer := time.NewTimer(duration)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
