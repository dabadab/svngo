package server

import (
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

// Oversized forms are rejected whether the CSRF token comes in the header or
// in the body, and no temp files stay behind.
func TestFormSizeLimit(t *testing.T) {
	requireSVN(t)
	e := startEnv(t, testConfig(t, t.TempDir()))
	admin := e.client()
	admin.login("admin", "Admin-Pass-1")
	admin.get("/admin/")
	admin.postOK("/admin/users", url.Values{"username": {"bob"}, "password": {"Bob-Pass-123"}, "password2": {"Bob-Pass-123"}})
	bob := e.client()
	bob.login("bob", "Bob-Pass-123")
	bob.get("/admin/account")

	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	post := func(size int, header bool) int {
		t.Helper()
		const b = "BOUNDARY"
		body := "--" + b + "\r\nContent-Disposition: form-data; name=\"_csrf\"\r\n\r\n" + bob.csrf +
			"\r\n--" + b + "\r\nContent-Disposition: form-data; name=\"lang\"\r\n\r\nko" +
			"\r\n--" + b + "\r\nContent-Disposition: form-data; name=\"f\"; filename=\"f\"\r\n\r\n" +
			strings.Repeat("x", size) + "\r\n--" + b + "--\r\n"
		req, _ := http.NewRequest("POST", e.srv.URL+"/admin/account/lang", strings.NewReader(body))
		req.Header.Set("Content-Type", "multipart/form-data; boundary="+b)
		if header {
			req.Header.Set("X-CSRF-Token", bob.csrf)
		}
		resp, err := bob.http.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode
	}
	for _, header := range []bool{true, false} {
		if st := post(1<<20, header); st != http.StatusSeeOther {
			t.Errorf("1 MB form, token in header=%v: status %d", header, st)
		}
		// slightly above the limit so the client can still read the answer
		if st := post(maxFormBytes+1000, header); st != http.StatusRequestEntityTooLarge {
			t.Errorf("oversized form, token in header=%v: status %d", header, st)
		}
	}
	if ents, err := os.ReadDir(tmp); err != nil || len(ents) != 0 {
		t.Errorf("temp files left behind: %v %v", ents, err)
	}
	if st, _ := bob.get("/admin/account"); st != http.StatusOK {
		t.Errorf("session unusable afterwards: %d", st)
	}
}
