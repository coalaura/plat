package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"plat/internal/acme"
	"plat/internal/storage"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
)

func HandleACMEChallenge(config *Config, data *Storage) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		token, found := strings.CutPrefix(request.Header.Get("Authorization"), "Bearer ")
		credential := config.ACME.Authenticate(token)

		if !found || credential == nil {
			abort(writer, http.StatusUnauthorized, "unauthorized")

			return
		}

		if request.Method == http.MethodDelete {
			id := chi.URLParam(request, "challenge")
			if !acme.ValidID(id) {
				abort(writer, http.StatusBadRequest, "invalid challenge ID")

				return
			}

			err := data.DeleteACMEChallenge(credential, id)
			if err != nil {
				abortACME(writer, err)

				return
			}

			okay(writer, nil)

			return
		}

		key := request.Header.Get("Idempotency-Key")
		if !acme.ValidID(key) {
			abort(writer, http.StatusBadRequest, "a valid Idempotency-Key header is required")

			return
		}

		var challenge acme.Request

		request.Body = http.MaxBytesReader(writer, request.Body, 4096)

		decoder := json.NewDecoder(request.Body)
		decoder.DisallowUnknownFields()

		err := decoder.Decode(&challenge)
		if err == nil {
			err = challenge.Validate()
		}

		if err == nil {
			var extra any

			err = decoder.Decode(&extra)
			if errors.Is(err, io.EOF) {
				err = nil
			} else {
				err = errors.New("expected one JSON object")
			}
		}

		if err != nil {
			abort(writer, http.StatusBadRequest, err.Error())

			return
		}

		created, err := data.CreateACMEChallenge(credential, key, challenge, time.Now())
		if err != nil {
			abortACME(writer, err)

			return
		}

		okay(writer, created)
	}
}

func expireACMEChallenges(ctx context.Context, data *Storage) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			err := data.ExpireACMEChallenges(now)
			if err != nil {
				log.Warnf("ACME challenge expiry failed: %v", err)
			}
		}
	}
}

func abortACME(writer http.ResponseWriter, err error) {
	status := http.StatusInternalServerError

	switch {
	case errors.Is(err, storage.ErrACMEForbidden):
		status = http.StatusForbidden
	case errors.Is(err, storage.ErrACMEConflict), errors.Is(err, storage.ErrACMEZone):
		status = http.StatusConflict
	case errors.Is(err, storage.ErrACMELimit):
		status = http.StatusTooManyRequests
	}

	if status == http.StatusInternalServerError {
		log.Warnf("ACME challenge operation failed: %v", err)

		abort(writer, status, "unable to persist ACME challenge")

		return
	}

	abort(writer, status, err.Error())
}
