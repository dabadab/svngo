package server

import (
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"testing"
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
