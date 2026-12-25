//go:build unix

package server

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"guardian/internal/store"
)

func TestWaitingHasALimit(t *testing.T) {
	s := &Server{cfg: Config{Log: slog.New(slog.DiscardHandler)}, turn: make(chan struct{}, 1), wait: 10 * time.Millisecond}
	r := httptest.NewRequest("GET", "/", nil)
	if !s.lock(httptest.NewRecorder(), r) {
		t.Fatal("free turn refused")
	}
	w := httptest.NewRecorder()
	if s.lock(w, r) || w.Code != 503 {
		t.Fatal("two requests at once:", w.Code)
	}
	s.unlock()
	if !s.lock(httptest.NewRecorder(), r) {
		t.Fatal("the turn was not given back")
	}
}

func TestUnsureIsNotCalledUnauthorized(t *testing.T) {
	s := &Server{cfg: Config{Log: slog.New(slog.DiscardHandler)}}
	for want, err := range map[string]error{"OUTCOME_UNKNOWN": fmt.Errorf("x: %w", store.ErrUnsure), "UNAVAILABLE": errors.New("x")} {
		w := httptest.NewRecorder()
		s.unavailable(w, err)
		if b := w.Body.String(); w.Code != 503 || !strings.Contains(b, want) || strings.Contains(b, "nothing was authorized") != (want == "UNAVAILABLE") {
			t.Error(want, w.Code, b)
		}
	}
}
