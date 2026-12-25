//go:build unix

package server

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"guardian/internal/policy"
	"guardian/internal/store"
)

func TestWaitingHasALimit(t *testing.T) {
	s := &Server{cfg: Config{Log: slog.New(slog.DiscardHandler)}, wait: 10 * time.Millisecond}
	o, other := &organisation{turn: make(chan struct{}, 1)}, &organisation{turn: make(chan struct{}, 1)}
	r := httptest.NewRequest("GET", "/", nil)
	if !s.lock(o, httptest.NewRecorder(), r) {
		t.Fatal("free turn refused")
	}
	w := httptest.NewRecorder()
	if s.lock(o, w, r) || w.Code != 503 {
		t.Fatal("two requests at once:", w.Code)
	}
	if !s.lock(other, httptest.NewRecorder(), r) {
		t.Fatal("one organisation waits for another")
	}
	o.unlock()
	if !s.lock(o, httptest.NewRecorder(), r) {
		t.Fatal("the turn was not given back")
	}
}

func TestUnsureIsNotCalledUnauthorized(t *testing.T) {
	s := &Server{cfg: Config{Log: slog.New(slog.DiscardHandler)}}
	for want, err := range map[string]error{"OUTCOME_UNKNOWN": fmt.Errorf("x: %w", store.ErrUnsure), "UNAVAILABLE": errors.New("x")} {
		w := httptest.NewRecorder()
		s.unavailable(w, httptest.NewRequest("GET", "/", nil), &organisation{}, err)
		if b := w.Body.String(); w.Code != 503 || !strings.Contains(b, want) || strings.Contains(b, "nothing was authorized") != (want == "UNAVAILABLE") {
			t.Error(want, w.Code, b)
		}
	}
}

func TestOneSigningKeyForEachOrganisation(t *testing.T) {
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	o := Organisation{Rules: &policy.Rules{}, SigningKey: key}
	if _, err := New(Config{Organisations: map[string]Organisation{"a": o}}); err != nil {
		t.Fatal(err)
	}
	for name, list := range map[string]map[string]Organisation{"none": nil, "same key": {"a": o, "b": o}, "bad name": {"A": o}, "no policy": {"a": {SigningKey: key}}, "no key": {"a": {Rules: o.Rules}}} {
		if _, err := New(Config{Organisations: list}); err == nil {
			t.Error("accepted:", name)
		}
	}
}

func TestLogNamesTheDamagedOrganisation(t *testing.T) {
	var log strings.Builder
	s := &Server{cfg: Config{Log: slog.New(slog.NewTextHandler(&log, nil))}}
	w := httptest.NewRecorder()
	s.unavailable(w, httptest.NewRequest("GET", "/", nil), &organisation{name: "client-b"}, fmt.Errorf("%w: event 3", store.ErrCorrupt))
	if !strings.Contains(log.String(), Refused) || !strings.Contains(log.String(), "organisation=client-b") {
		t.Error(log.String())
	}
	if w.Code != 503 || strings.Contains(w.Body.String(), "event 3") || strings.Contains(w.Body.String(), "client-b") {
		t.Error(w.Code, w.Body.String())
	}
}
