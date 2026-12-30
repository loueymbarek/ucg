//go:build unix

package lab

import (
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/store"
)

type slowBody struct {
	w    *io.PipeWriter
	code chan int
}

// slow sends the headers of r and keeps its body open, until finish.
func (s *copying) slow(r *http.Request) slowBody {
	pr, pw := io.Pipe()
	r.Body, r.GetBody, r.ContentLength = pr, nil, -1
	b := slowBody{pw, make(chan int, 1)}
	c := *s.Web.Client()
	c.Jar = nil
	go func() {
		res, err := c.Do(r)
		if err != nil {
			b.code <- 0
			return
		}
		res.Body.Close()
		b.code <- res.StatusCode
	}()
	go pw.Write([]byte("{"))
	return b
}

// A false message gets the same answer whether the connection exists or not.
func TestAttackFalseMessagesGiveNoHint(t *testing.T) {
	s, c, _ := messaging(t)
	false_ := "whsec_" + strings.Repeat("A", 43) + "="
	invented := "con_" + strings.Repeat("0", 32)
	large := strings.Repeat(" ", 1<<20+1)
	a, at := s.post(t, s.signed(t, c.ID, false_, "m", large, time.Now()))
	b, bt := s.post(t, s.signed(t, invented, false_, "m", large, time.Now()))
	if a != b {
		t.Error("a body over 1 MB tells whether the connection takes messages:", a, at, "| invented:", b, bt)
	}
}

// Somebody without the secret, who knows the address of the webhook, cannot stop the messages of GitLab.
func TestAttackUnsignedCannotBlockAConnection(t *testing.T) {
	s, c, h := messaging(t)
	false_ := "whsec_" + strings.Repeat("A", 43) + "="
	var held []slowBody
	for range 8 { // all places of a connection
		held = append(held, s.slow(s.signed(t, c.ID, false_, "x", "{}", time.Now())))
	}
	time.Sleep(200 * time.Millisecond)
	code, text := s.post(t, s.signed(t, c.ID, h.Secret, "real", pipelineMessage(11, "running"), time.Now()))
	cut := 0
	for _, b := range held { // one was cut off long before its 5 seconds
		select {
		case <-b.code:
			cut++
		case <-time.After(100 * time.Millisecond):
		}
		b.w.Close()
	}
	if cut != 1 {
		t.Error("cut off:", cut)
	}
	if code != 202 {
		t.Error("8 unsigned slow requests block the real message:", code, text)
	}
}

// A secret that is replaced, or a connection that is removed, while the body is read: not accepted.
func TestAttackSecretEndsWhileReading(t *testing.T) {
	for _, what := range []string{"replaced", "removed secret", "removed connection"} {
		t.Run(what, func(t *testing.T) {
			s, c, h := messaging(t)
			r := s.signed(t, c.ID, h.Secret, "m", "{}", time.Now())
			b := s.slow(r)
			time.Sleep(200 * time.Millisecond)
			switch what {
			case "replaced":
				s.webhook(t, c.ID)
			case "removed secret":
				s.owner.integration("DELETE", connectionsAPI+"/"+c.ID+"/webhook", "", 200)
			default:
				s.owner.integration("DELETE", connectionsAPI+"/"+c.ID, "", 200)
			}
			b.w.Write([]byte("}"))
			b.w.Close()
			if code := <-b.code; code != 401 {
				t.Error(code)
			}
			if list := s.messages(t, c.ID); len(list) != 0 {
				t.Error(list)
			}
		})
	}
}

// A body that never ends does not hold its place.
func TestAttackSlowBodyEnds(t *testing.T) {
	s, c, h := messaging(t)
	began := time.Now()
	b := s.slow(s.signed(t, c.ID, h.Secret, "m", "{}", time.Now()))
	select {
	case code := <-b.code:
		if code != 413 && code != 0 || time.Since(began) > 7*time.Second {
			t.Error(code, time.Since(began))
		}
	case <-time.After(8 * time.Second):
		t.Error("still held")
	}
	b.w.Close()
}

// Many copies of one message at the same moment count once.
func TestAttackManyCopiesAtOnce(t *testing.T) {
	s, c, h := messaging(t)
	now := time.Now()
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for range 40 {
		r := s.signed(t, c.ID, h.Secret, "same", pipelineMessage(11, "running"), now)
		wg.Go(func() {
			code, text := s.post(t, r)
			mu.Lock()
			defer mu.Unlock()
			if strings.Contains(text, "accepted") {
				accepted++
			} else if code != 429 && !strings.Contains(text, "known") {
				t.Error(code, text)
			}
		})
	}
	wg.Wait()
	if list := s.handled(t, c.ID); accepted != 1 || len(list) != 1 {
		t.Error(accepted, list)
	}
}

// Hostile but signed bodies never give 500 and leave the records usable.
func TestAttackHostileBodies(t *testing.T) {
	s, c, h := messaging(t)
	deep := strings.Repeat(`{"a":`, 100000) + "1" + strings.Repeat("}", 100000)
	bodies := []string{
		deep, `{"object_kind":"pipeline","x":` + deep + `}`,
		`{"object_kind":"push","object_kind":"pipeline","object_attributes":{"id":11},"project":{"id":1}}`,
		`{"object_kind":"pipeline","object_attributes":{"id":1e400},"project":{"id":1}}`,
		`{"object_kind":"pipeline","object_attributes":{"id":9223372036854775807},"project":{"id":1}}`,
		`{"object_kind":"pipeline","object_attributes":{"id":-1},"project":{"id":1}}`,
		`{"object_kind":"a\u0000b"}`, "{\"object_kind\":\"\xff\xfe\"}", "\x00", "", "null", `{"object_kind":"` + strings.Repeat("a", 100000) + `"}`,
		`{"object_kind":"pipeline","object_attributes":{"id":11},"project":"x"}`,
		`{"OBJECT_KIND":"build","project_id":1,"pipeline_id":11,"a":"\u0000"}`,
	}
	for i, body := range bodies {
		// Not over s.Web: the contract check of the lab wants an object, and these are none.
		w := httptest.NewRecorder()
		s.Server.ServeHTTP(w, s.signed(t, c.ID, h.Secret, "h-"+string(rune('a'+i)), body, time.Now()))
		if w.Code != 202 {
			t.Error(i, w.Code, w.Body)
		}
	}
	if list := s.messages(t, c.ID); len(list) != len(bodies) {
		t.Error(len(list))
	}
	s.stop()
	s.restart(t)
	if code, text := s.owner.get(connectionsAPI + "/" + c.ID + "/messages"); code != 200 {
		t.Error(code, text)
	}
	if code, text := s.owner.get("/api/v1/audit"); code != 200 {
		t.Error(code, text)
	}
}

// A hostile query of a reader is answered 400 or an empty list, not as a failure of the server.
func TestAttackHostileBefore(t *testing.T) {
	s, c, _ := messaging(t)
	for _, q := range []string{"before=%00", "before=%ff"} {
		if code, text := s.owner.get(connectionsAPI + "/" + c.ID + "/messages?" + q); code >= 500 {
			t.Error(q, code, text)
		}
	}
	if code, _ := s.owner.get(connectionsAPI + "/" + c.ID + "/messages"); code != 200 {
		t.Error("after it:", code)
	}
}

// A new token while messages wait: they are handled with the new one.
func TestAttackNewTokenWhileMessagesWait(t *testing.T) {
	s, c, h := messaging(t)
	s.stop()
	s.gitlab.Run("1", 12, "failed", time.Now())
	if code, text := s.post(t, s.signed(t, c.ID, h.Secret, "m", pipelineMessage(12, "success"), time.Now())); code != 202 {
		t.Fatal(code, text)
	}
	s.owner.integration("PUT", connectionsAPI+"/"+c.ID+"/token", `{"token":"`+otherToken+`"}`, 200)
	s.start()
	list := s.handled(t, c.ID)
	if len(list) != 1 || list[0].Status != store.MessageDone || !slices.Contains(s.runs(t, c.ID, "1"), "12 failed") {
		t.Error(list, s.runs(t, c.ID, "1"))
	}
}
