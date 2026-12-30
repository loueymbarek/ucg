//go:build unix

package lab

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"guardian/internal/connector/gitlabtest"
	"guardian/internal/roles"
	"guardian/internal/store"
)

// TestBrowser runs web/test/pages.test.mjs and attack.test.mjs: the pages in a real browser, with the real server. The browser
// test asks a small helper to change things that a person cannot change. ./scripts/web-check.sh starts it.
func TestBrowser(t *testing.T) {
	if os.Getenv("UCG_BROWSER") == "" {
		t.Skip("UCG_BROWSER is not set; run ./scripts/web-check.sh")
	}
	s := newCrossing(t, typed).connect(t)
	for name, g := range map[string]roles.Grant{
		"approver":  {Role: roles.PlatformEngineer, Projects: []string{"payments"}, Approves: []string{"trial"}, Accounts: map[string]string{s.gitlab.URL: "user_id:5"}},
		"starter":   {Role: roles.PlatformEngineer, Projects: []string{"payments"}, Approves: []string{"trial"}, Accounts: map[string]string{s.gitlab.URL: "user_id:7"}}, // like the token of the pipeline
		"auditor":   {Role: roles.Auditor, AllProjects: true},
		"developer": {Role: roles.Developer, Projects: []string{"payments"}},
		"billing":   {Role: roles.BillingViewer, AllProjects: true},
	} {
		s.give(t, "lab-org", s.a, name, g)
	}
	// Browsers do not take the kind of certificate that the lab makes, and that "ucg-server init" makes.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	one := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(24 * time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, one, one, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	s.Pool.AddCert(cert)
	for _, w := range []*httptest.Server{s.Web, s.a.Server} {
		w.TLS.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	}
	s.Web.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs = s.Pool
	s.a.Now = s.Now
	do := map[string]func(q map[string]string) any{
		// The next person who signs in.
		"person": func(q map[string]string) any {
			s.a.Subject = q["subject"]
			s.a.Claims = func(c map[string]any) {
				if q["name"] != "" {
					c["name"] = q["name"]
				}
			}
			return nil
		},
		"release": func(q map[string]string) any {
			r, code := s.asks(t, q["environment"])
			if code != 201 {
				t.Error(code, r)
			}
			return map[string]any{"id": r.ID, "status": r.Status}
		},
		"gateway": func(map[string]string) any {
			if err := s.Gateway.Once(context.Background(), s.Client); err != nil {
				t.Error(err)
			}
			return nil
		},
		"rules": func(q map[string]string) any { // of the branch: with a warning for the person who approves
			s.gitlab.Lock()
			defer s.gitlab.Unlock()
			level := 0
			if q["direct"] != "" {
				level = 40
			}
			s.gitlab.Rules = []gitlabtest.Object{{"name": "main", "allow_force_push": false, "push_access_levels": []gitlabtest.Object{{"access_level": level}}}}
			return nil
		},
		// Text that somebody outside chose, in the records and so in the pages.
		"record": func(q map[string]string) any {
			if err := s.Stores["lab-org"].AddRefusal(context.Background(), store.Refusal{Issuer: s.a.URL, Person: "outside", Detail: q["text"]}); err != nil {
				t.Error(err)
			}
			return nil
		},
		"events": func(map[string]string) any {
			list, _, err := s.Stores["lab-org"].Events(context.Background(), 0, 100)
			if err != nil {
				t.Error(err)
			}
			return list
		},
		"later": func(q map[string]string) any {
			d, _ := time.ParseDuration(q["time"])
			s.ahead.Add(int64(d))
			return nil
		},
	}
	help := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q map[string]string
		f := do[strings.TrimPrefix(r.URL.Path, "/")]
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || f == nil {
			http.Error(w, "unknown", 400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"answer": f(q)})
	}))
	defer help.Close()
	// Each file alone, so that the attacks also run when a test of the pages fails.
	for _, file := range []string{"test/pages.test.mjs", "test/attack.test.mjs"} {
		c := exec.Command("node", "--test", "--test-reporter=spec", file)
		c.Dir = "../../web"
		c.Env = append(os.Environ(), "UCG_URL="+s.Web.URL, "UCG_HELP="+help.URL, "UCG_READ_TOKEN="+readToken, "UCG_OTHER_TOKEN="+otherToken)
		out, err := c.CombinedOutput()
		t.Logf("%s", out)
		if err != nil {
			t.Error(file, err)
		}
	}
}
