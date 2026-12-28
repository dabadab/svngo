package server

import (
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Parallel guesses must not get past the limit before failures are counted.
func TestLoginRateLimitParallel(t *testing.T) {
	requireSVN(t)
	e := startEnv(t, testConfig(t, t.TempDir()))
	clients := make([]*client, 40)
	for i := range clients {
		clients[i] = e.client()
		clients[i].get("/admin/login")
	}
	status := make([]int, len(clients))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, c := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			status[i], _, _ = c.post("/admin/login", url.Values{"username": {"admin"}, "password": {"wrong-" + strconv.Itoa(i)}})
		}()
	}
	close(start)
	wg.Wait()
	checked := 0
	for _, st := range status {
		switch st {
		case http.StatusUnauthorized:
			checked++
		case http.StatusTooManyRequests:
		default:
			t.Fatalf("unexpected status %d", st)
		}
	}
	if checked != 10 {
		t.Fatalf("%d passwords were checked, the limit is 10", checked)
	}
}

// Failed logins must take about the same time for administrators, SVN users
// and unknown names.
func TestLoginTimingDoesNotRevealUsers(t *testing.T) {
	requireSVN(t)
	cfg := testConfig(t, t.TempDir())
	cfg.BcryptCost = 10
	e := startEnv(t, cfg)
	admin := e.client()
	admin.login("admin", "Admin-Pass-1")
	admin.get("/admin/")
	admin.postOK("/admin/users", url.Values{"username": {"bob"}, "password": {"Bob-Pass-123"}, "password2": {"Bob-Pass-123"}})

	// the fastest of several interleaved runs is the least noisy measure
	fastest := map[string]time.Duration{}
	for range 5 {
		for _, u := range []string{"admin", "bob", "nobody"} {
			start := time.Now()
			if _, _, ok := e.app.checkCredentials(t.Context(), u, "wrong-password"); ok {
				t.Fatal("wrong password accepted")
			}
			if d := time.Since(start); fastest[u] == 0 || d < fastest[u] {
				fastest[u] = d
			}
		}
	}
	for _, u := range []string{"admin", "bob"} {
		if r := float64(fastest[u]) / float64(fastest["nobody"]); r < 0.75 || r > 1.33 {
			t.Errorf("%s takes %v, an unknown user %v", u, fastest[u], fastest["nobody"])
		}
	}
	t.Log(fastest)
}

// Failed logins from elsewhere must not lock an administrator out of an
// address they normally use, while the account stays protected everywhere else.
func TestLoginLockoutFromOtherAddress(t *testing.T) {
	requireSVN(t)
	e := startEnv(t, testConfig(t, t.TempDir()))
	const home, attacker, other = "198.51.100.1", "203.0.113.66", "203.0.113.67"
	if st := e.clientFrom(home).login("admin", "Admin-Pass-1"); st != http.StatusSeeOther {
		t.Fatalf("first login: %d", st)
	}
	for range 10 {
		e.clientFrom(attacker).login("admin", "guess")
	}
	if st := e.clientFrom(other).login("admin", "guess"); st != http.StatusTooManyRequests {
		t.Errorf("guessing continues from another address: %d", st)
	}
	if st := e.clientFrom(home).login("admin", "Admin-Pass-1"); st != http.StatusSeeOther {
		t.Errorf("administrator locked out at the usual address: %d", st)
	}
	if st := e.clientFrom(other).login("admin", "guess"); st != http.StatusTooManyRequests {
		t.Errorf("a login at the usual address lifted the block: %d", st)
	}
	for range 10 {
		e.clientFrom(home).login("admin", "guess")
	}
	if st := e.clientFrom(home).login("admin", "Admin-Pass-1"); st != http.StatusTooManyRequests {
		t.Errorf("the per IP limit must still apply to known addresses: %d", st)
	}
}
