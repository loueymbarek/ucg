//go:build unix

package lab

// Attacks that combine weaknesses of several parts of step 1.

import (
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"guardian/internal/server"
	"guardian/internal/store"
)

// theClient builds cmd/ucg and returns a command for a release of art with key.
func theClient(t *testing.T, l *Lab, key, art string) (*exec.Cmd, *lockedBuffer) {
	t.Helper()
	bin, ca := filepath.Join(t.TempDir(), "ucg"), filepath.Join(t.TempDir(), "ca.crt")
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/ucg").CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: l.CA.Cert.Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(bin, "release", "request", "-server", l.Web.URL, "-ca", ca, "-project", "payments", "-environment", "production",
		"-artifact", art, "-param", "replicas=2", "-timeout", "30s")
	c.Env = append(os.Environ(), "UCG_KEY="+key)
	out := &lockedBuffer{}
	c.Stdout, c.Stderr = out, out
	return c, out
}

type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// The answer to the first request is lost after the server saved it. The client
// sends it again with the same key: one release and one deployment.
func TestAttackStep1LostAnswer(t *testing.T) {
	l, art := build(t)
	before := wrap
	t.Cleanup(func() { wrap = before })
	var mu sync.Mutex
	posts := 0
	wrap = func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" && r.URL.Path == api {
				mu.Lock()
				posts++
				first := posts == 1
				mu.Unlock()
				if first {
					next.ServeHTTP(httptest.NewRecorder(), r)
					panic(http.ErrAbortHandler)
				}
			}
			next.ServeHTTP(w, r)
		})
	}
	restartServer(t, l)
	c, out := theClient(t, l, l.Key, art)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	for {
		select {
		case err := <-done:
			deployments(t, l, 1)
			if err != nil || len(find(audit(t, l, "lab-org", ""), "requested")) != 1 || posts != 2 {
				t.Fatal(err, posts, out)
			}
			return
		case <-time.After(200 * time.Millisecond):
			if err := l.Gateway.Once(ctx, l.Client); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// A stolen key asks for a release, and is revoked before the gateway collects the
// grant. Nothing may be deployed, and "denied" must not be said of a release that is.
func TestAttackStep1RevokedKeyWhileTheClientWaits(t *testing.T) {
	l, art := build(t)
	key, k, err := l.Keys.Create("lab-org", "payments", "stolen", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c, out := theClient(t, l, key, art)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	for !strings.Contains(out.String(), "release rel_") {
		time.Sleep(50 * time.Millisecond)
	}
	if err := l.Keys.Revoke(k.ID); err != nil {
		t.Fatal(err)
	}
	_ = c.Wait()
	l.Server.RecordKeys(ctx) // the revocation is in the audit record
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	if _, n := l.Deployed(); n != 0 || c.ProcessState.ExitCode() != 13 {
		t.Errorf("deployed %d time(s) after the key was revoked; the client ended with code %d: %s", n, c.ProcessState.ExitCode(), out)
	}
}

// The server says "expired, nothing was deployed". That must stay true, also when
// its clock is set back afterwards.
func TestAttackStep1ExpiredStaysExpired(t *testing.T) {
	l, art := build(t)
	var mu sync.Mutex
	var ahead time.Duration
	set := func(d time.Duration) { mu.Lock(); ahead = d; mu.Unlock() }
	l.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return time.Now().Add(ahead) }
	restartServer(t, l)
	r, code, err := l.Ask("production", art, map[string]string{"replicas": "2"})
	if err != nil || code != 201 {
		t.Fatal(code, err)
	}
	other, code, err := l.Ask("production", art, map[string]string{"replicas": "3"})
	if err != nil || code != 201 {
		t.Fatal(code, err)
	}
	set(11 * time.Minute)
	// Nobody asks for the other one, but the gateway calls.
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	if rel, err := l.Stores["lab-org"].Release(ctx, other.ID); err != nil || rel.Status != store.StatusExpired {
		t.Error("only shown, not saved:", rel, err)
	}
	if s, err := l.Status(r.ID); err != nil || s.Status != store.StatusExpired {
		t.Fatal(s.Status, err)
	}
	set(0)
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	deployments(t, l, 0)
}

// Keys of one project send as many large requests as they can. The parameters are
// not valid for the gateway, but the server does not know that. The deployments of
// another project must go on.
func TestAttackStep1LargeParametersDoNotStopTheGateway(t *testing.T) {
	l, art := build(t)
	l.Policy = strings.Replace(Policy, `"projects":["payments"],"min_level":1`, `"projects":["payments","web"],"min_level":1`, 1)
	restartServer(t, l)
	params := map[string]string{}
	for i := range 16 {
		params[fmt.Sprintf("p%d", i)] = strings.Repeat("\x01", 256)
	}
	const keys, each = 26, 20
	last := ""
	for k := range keys {
		var err error
		if last, _, err = l.Keys.Create("lab-org", "web", fmt.Sprint("w", k), time.Hour); err != nil {
			t.Fatal(err)
		}
		for i := range each {
			if code, err := l.Call("POST", api, last, server.ReleaseRequest{Project: "web", Environment: "production", Artifact: art, Params: params}, nil); err != nil || code != 201 {
				t.Fatal(k, i, code, err)
			}
		}
	}
	more := server.ReleaseRequest{Project: "web", Environment: "production", Artifact: art}
	if code, err := l.Call("POST", api, last, more, nil); err != nil || code != 429 {
		t.Error("no limit for a key:", code, err)
	}
	r, code, err := l.Ask("production", art, map[string]string{"replicas": "2"})
	if err != nil || code != 201 {
		t.Fatal("another key has to wait:", code, err)
	}
	l.Client.HTTP.Timeout = 30 * time.Second // like the real gateway
	for range 8 {
		if err = l.Gateway.Once(ctx, l.Client); err != nil {
			t.Error(err)
		}
	}
	if s, _ := l.Status(r.ID); s.Status != "succeeded" {
		t.Errorf("the other project is %q", s.Status)
	}
	// Finished releases make room again.
	if code, err := l.Call("POST", api, last, more, nil); err != nil || code != 201 {
		t.Error("still no room:", code, err)
	}
}

// A grant that is on its way is not sent again after its key was revoked, and a key
// that is not in the file, or came back from an old copy, stops its releases too.
func TestAttackStep1StoppedKeys(t *testing.T) {
	for name, change := range map[string]func(l *Lab, id string, old []byte) error{
		"revoked": func(l *Lab, id string, _ []byte) error { return l.Keys.Revoke(id) },
		"removed": func(l *Lab, _ string, _ []byte) error { return os.WriteFile(l.Keys.Path, []byte("[]"), 0o600) },
		"moved": func(l *Lab, _ string, old []byte) error {
			return os.WriteFile(l.Keys.Path, []byte(strings.Replace(string(old), "lab-org", "client-b", 1)), 0o600)
		},
		"came back": func(l *Lab, id string, old []byte) error {
			if err := l.Keys.Revoke(id); err != nil {
				return err
			}
			l.Server.RecordKeys(ctx)
			return os.WriteFile(l.Keys.Path, old, 0o600)
		},
		"not readable": func(l *Lab, _ string, _ []byte) error { return os.WriteFile(l.Keys.Path, []byte("x"), 0o600) },
	} {
		for _, issued := range []bool{false, true} {
			t.Run(fmt.Sprint(name, issued), func(t *testing.T) {
				l, art := build(t)
				r, code, err := l.Ask("production", art, map[string]string{"replicas": "2"})
				if err != nil || code != 201 {
					t.Fatal(code, err)
				}
				if issued { // the answer with the grant never reached the gateway
					if list, _, err := l.Client.Grants(ctx, l.Gateway.Ledger()); err != nil || len(list) != 1 {
						t.Fatal(list, err)
					}
				}
				old, err := os.ReadFile(l.Keys.Path)
				if err != nil {
					t.Fatal(err)
				}
				id := strings.Split(l.Key, "_")[1]
				if err := change(l, id, old); err != nil {
					t.Fatal(err)
				}
				if err := l.Gateway.Once(ctx, l.Client); (err != nil) != (name == "not readable") {
					t.Error(err)
				}
				deployments(t, l, 0)
				want := map[bool]string{true: "deploying", false: "expired"}[issued]
				if name == "not readable" && !issued {
					want = "pending"
				}
				rel, err := l.Stores["lab-org"].Release(ctx, r.ID)
				if err != nil || rel.Status != want {
					t.Error(rel, err)
				}
			})
		}
	}
}

// A sign-in that began more than 10 minutes ago is refused, also while the token
// of the provider is new.
func TestAttackStep1OldSignInCannotBeFinished(t *testing.T) {
	l, _, _, _ := people(t)
	var mu sync.Mutex
	var ahead time.Duration
	set := func(d time.Duration) { mu.Lock(); ahead = d; mu.Unlock() }
	l.Now = func() time.Time { mu.Lock(); defer mu.Unlock(); return time.Now().Add(ahead) }
	restartServer(t, l)
	b := newBrowser(t, l)
	set(-11 * time.Minute)
	back := b.callback("lab-org")
	set(0)
	code, _ := b.get(back)
	if me, _ := b.me(); code != 403 || me != 401 {
		t.Error("an old sign-in was finished:", code, me)
	}
}

// Somebody with the database user of the server sets a finished release back to
// "pending" while the server runs. The ledger of the gateway still refuses it,
// and the next start refuses the organisation.
func TestAttackStep1ReleaseSetBackInTheDatabase(t *testing.T) {
	l, art := build(t)
	r := release(t, l, "production", art, "succeeded")
	restricted(t, l, "update ucg.releases set status = 'pending', reason = '', grant_id = null, grant_epoch = null, grant_expires = null, grant_envelope = null where id = '"+r.ID+"'")
	if err := l.Gateway.Once(ctx, l.Client); err != nil {
		t.Fatal(err)
	}
	deployments(t, l, 1)
	restartServer(t, l)
	if code, err := l.Call("GET", api+"/"+r.ID, l.Key, nil, nil); err != nil || code != 503 {
		t.Error("an edited organisation is served:", code, err)
	}
}
