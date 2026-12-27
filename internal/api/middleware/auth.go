package middleware

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"crowdsec-manager/internal/models"

	"github.com/gin-gonic/gin"
)

const (
	sessionCookieName = "csm_session"
	sessionLifetime   = 12 * time.Hour
	maxSessionBody    = 4096
)

// TokenMatches compares a presented secret with the configured API token.
// Both sides are hashed first so the comparison does not leak the length.
func TokenMatches(got, want string) bool {
	if got == "" || want == "" {
		return false
	}
	sumGot := sha256.Sum256([]byte(got))
	sumWant := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(sumGot[:], sumWant[:]) == 1
}

func bearerToken(header string) string {
	const scheme = "bearer "
	if len(header) < len(scheme) || !strings.EqualFold(header[:len(scheme)], scheme) {
		return ""
	}
	return strings.TrimSpace(header[len(scheme):])
}

func presentedToken(c *gin.Context) string {
	if token := bearerToken(c.GetHeader("Authorization")); token != "" {
		return token
	}
	return ""
}

// sessionValue builds "<expiry>.<HMAC>" so the cookie never carries API_TOKEN
// itself and stops being accepted after sessionLifetime. Changing API_TOKEN
// revokes every session.
func sessionValue(token string, expiry int64) string {
	mac := hmac.New(sha256.New, []byte(token))
	payload := strconv.FormatInt(expiry, 10)
	mac.Write([]byte("csm-session:" + payload))
	return payload + "." + hex.EncodeToString(mac.Sum(nil))
}

func validSession(value, token string, now time.Time) bool {
	payload, _, found := strings.Cut(value, ".")
	if !found {
		return false
	}
	expiry, err := strconv.ParseInt(payload, 10, 64)
	if err != nil || now.Unix() >= expiry {
		return false
	}
	return TokenMatches(value, sessionValue(token, expiry))
}

func authenticated(c *gin.Context, token string) bool {
	if token == "" {
		return false
	}
	if presented := presentedToken(c); presented != "" {
		return TokenMatches(presented, token)
	}
	cookie, err := c.Cookie(sessionCookieName)
	return err == nil && validSession(cookie, token, time.Now())
}

// RequireAuth rejects /api requests that do not present API_TOKEN as a
// Bearer credential or a valid session cookie set by CreateSession.
func RequireAuth(token string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if !authenticated(c, token) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, models.Response{
				Success: false,
				Error:   "unauthorized",
			})
			return
		}
		c.Next()
	}
}

// CreateSession checks API_TOKEN and sets an HttpOnly session cookie so
// same-origin browser calls, including WebSocket and EventSource, can
// authenticate without putting the secret in the query string.
func CreateSession(token string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var body struct {
			Token string `json:"token"`
		}
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, maxSessionBody)
		var tooLarge *http.MaxBytesError
		if err := c.ShouldBindJSON(&body); errors.As(err, &tooLarge) {
			c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, models.Response{
				Success: false,
				Error:   "request too large",
			})
			return
		}
		presented := strings.TrimSpace(body.Token)
		if presented == "" {
			presented = bearerToken(c.GetHeader("Authorization"))
		}
		if !TokenMatches(presented, token) {
			c.AbortWithStatusJSON(http.StatusUnauthorized, models.Response{
				Success: false,
				Error:   "unauthorized",
			})
			return
		}
		secure := c.Request.TLS != nil || strings.EqualFold(c.GetHeader("X-Forwarded-Proto"), "https")
		c.SetSameSite(http.SameSiteStrictMode)
		value := sessionValue(token, time.Now().Add(sessionLifetime).Unix())
		c.SetCookie(sessionCookieName, value, int(sessionLifetime.Seconds()), "/", "", secure, true)
		c.Header("Cache-Control", "no-store")
		c.Status(http.StatusNoContent)
	}
}

// SessionStatus is a credential probe for the web UI. The auth middleware
// has already accepted the request by the time this runs.
func SessionStatus() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		c.Status(http.StatusNoContent)
	}
}

// TrustProxies limits which peers may set X-Forwarded-For. With an empty list
// the client address is always the TCP peer, so the rate limit cannot be
// bypassed with a forged header.
func TrustProxies(router *gin.Engine, proxies []string) error {
	if len(proxies) == 0 {
		return router.SetTrustedProxies(nil)
	}
	return router.SetTrustedProxies(proxies)
}

// ProtectAPI installs the origin gate on router and returns the /api group
// with rate limiting and authentication. POST /api/session is the only /api
// route that does not require an existing credential; it checks the token
// itself. /health is left for the caller to register and stays
// unauthenticated, but it still rejects a disallowed Origin.
func ProtectAPI(router *gin.Engine, token string, allowedOrigins []string) *gin.RouterGroup {
	router.Use(OriginGuard(allowedOrigins))
	api := router.Group("/api")
	api.Use(RateLimiter(100))
	api.POST("/session", CreateSession(token))
	api.Use(RequireAuth(token))
	api.GET("/session", SessionStatus())
	return api
}
