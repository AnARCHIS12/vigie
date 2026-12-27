package middleware_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"crowdsec-manager/internal/api/middleware"

	"github.com/gin-gonic/gin"
)

func TestOriginOnAnotherPortIsRejectedWhenHostHasNone(t *testing.T) {
	for _, origin := range []string{"http://mgr.example:3456", "https://mgr.example:8443"} {
		if middleware.OriginPermitted(origin, "mgr.example", nil) {
			t.Fatalf("%s accepted against a Host without port", origin)
		}
	}
	for _, origin := range []string{"http://mgr.example", "https://mgr.example", "https://mgr.example:443"} {
		if !middleware.OriginPermitted(origin, "mgr.example", nil) {
			t.Fatalf("%s rejected", origin)
		}
	}
}

func TestSessionCookieIsNotTheAPIToken(t *testing.T) {
	router := testRouter(nil)
	login := perform(router, http.MethodPost, "/api/session", "manager.example", "", "", `{"token":"`+testToken+`"}`)
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || strings.Contains(cookies[0].Value, testToken) || cookies[0].MaxAge <= 0 {
		t.Fatalf("unexpected cookie: %+v", cookies)
	}
	for value, want := range map[string]int{
		cookies[0].Value:       http.StatusNoContent,
		cookies[0].Value + "0": http.StatusUnauthorized,
		testToken:              http.StatusUnauthorized,
		"1.deadbeef":           http.StatusUnauthorized,
		"99999999999.deadbeef": http.StatusUnauthorized,
	} {
		req := httptest.NewRequest(http.MethodGet, "/api/session", nil)
		req.AddCookie(&http.Cookie{Name: cookies[0].Name, Value: value})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("cookie %q: status %d, want %d", value, rec.Code, want)
		}
	}
}

func TestOversizedSessionBodyIsRejected(t *testing.T) {
	body := `{"token":"` + testToken + `","pad":"` + strings.Repeat("A", 8192) + `"}`
	rec := perform(testRouter(nil), http.MethodPost, "/api/session", "manager.example", "", "", body)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
}

func TestForwardedForIsIgnoredUnlessProxyIsTrusted(t *testing.T) {
	clientIP := func(trusted []string) string {
		router := gin.New()
		if err := middleware.TrustProxies(router, trusted); err != nil {
			t.Fatal(err)
		}
		router.GET("/ip", func(c *gin.Context) { c.String(http.StatusOK, c.ClientIP()) })
		req := httptest.NewRequest(http.MethodGet, "/ip", nil)
		req.RemoteAddr = "10.0.0.2:4000"
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Body.String()
	}
	if got := clientIP(nil); got != "10.0.0.2" {
		t.Fatalf("untrusted: %s", got)
	}
	if got := clientIP([]string{"10.0.0.0/8"}); got != "203.0.113.9" {
		t.Fatalf("trusted: %s", got)
	}
}
