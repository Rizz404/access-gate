package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

func TestTOTPLogin(t *testing.T) {
	a, h := newTestAdmin(t)
	secret, _, err := newTOTP()
	if err != nil {
		t.Fatal(err)
	}
	a.TOTP = secret
	now := time.Unix(1_800_000_015, 0)
	a.Now = func() time.Time { return now }
	code := func(at time.Time) string {
		c, err := totp.GenerateCodeCustom(secret, at, totpOpts)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	try := func(pw, c, ip string) int {
		return do(h, "POST", "/login", url.Values{"password": {pw}, "code": {c}}, nil, ip).Code
	}

	if got := try("secret", "", "198.51.100.1"); got != http.StatusUnauthorized {
		t.Errorf("missing code: %d", got)
	}
	cur := code(now)
	wrong := "000000"
	if cur == wrong {
		wrong = "111111"
	}
	if got := try("secret", wrong, "198.51.100.1"); got != http.StatusUnauthorized {
		t.Errorf("wrong code: %d", got)
	}
	if got := try("wrong", cur, "198.51.100.2"); got != http.StatusUnauthorized {
		t.Errorf("wrong password + right code: %d", got)
	}
	// the wrong password above must not have burned the code
	if got := try("secret", cur, "198.51.100.2"); got != http.StatusSeeOther {
		t.Errorf("right password + right code: %d", got)
	}
	if got := try("secret", cur, "198.51.100.3"); got != http.StatusUnauthorized {
		t.Errorf("replayed code must fail: %d", got)
	}
	// next step, one step of skew in the past is accepted only if not yet used
	now = now.Add(totpPeriod * time.Second)
	if got := try("secret", code(now.Add(-totpPeriod*time.Second)), "198.51.100.3"); got != http.StatusUnauthorized {
		t.Errorf("previous (already used) step must fail: %d", got)
	}
	if got := try("secret", code(now.Add(totpPeriod*time.Second)), "198.51.100.3"); got != http.StatusSeeOther {
		t.Errorf("one step ahead (clock skew): %d", got)
	}
	now = now.Add(5 * totpPeriod * time.Second)
	if got := try("secret", code(now.Add(-3*totpPeriod*time.Second)), "198.51.100.4"); got != http.StatusUnauthorized {
		t.Errorf("code from 3 steps ago must fail: %d", got)
	}

	// bad codes count toward the same lockout as bad passwords
	for i := 0; i < maxFails; i++ {
		try("secret", "12345x", "198.51.100.9")
	}
	if got := try("secret", code(now), "198.51.100.9"); got != http.StatusTooManyRequests {
		t.Errorf("lockout after bad codes: %d", got)
	}
}

func TestLoginWithoutTOTPUnchanged(t *testing.T) {
	_, h := newTestAdmin(t)
	if w := do(h, "GET", "/login", nil, nil, ""); w.Code != 200 || strings.Contains(w.Body.String(), `name="code"`) {
		t.Error("code field must be hidden when TOTP is off")
	}
}

func TestValidTOTPSecret(t *testing.T) {
	s, _, _ := newTOTP()
	if !validTOTPSecret(s) || validTOTPSecret("not base32!") {
		t.Error("validTOTPSecret")
	}
}
