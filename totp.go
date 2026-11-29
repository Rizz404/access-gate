package main

import (
	"crypto/subtle"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

const totpPeriod = 30

var totpOpts = totp.ValidateOpts{Period: totpPeriod, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}

// newTOTP creates a secret and the otpauth:// URL authenticator apps import.
func newTOTP() (secret, url string, err error) {
	k, err := totp.Generate(totp.GenerateOpts{Issuer: "access-gate", AccountName: "admin"})
	if err != nil {
		return "", "", err
	}
	return k.Secret(), k.URL(), nil
}

// validTOTPSecret reports whether secret is usable base32.
func validTOTPSecret(secret string) bool {
	_, err := totp.GenerateCodeCustom(secret, time.Now(), totpOpts)
	return err == nil
}

// totpStep returns the time step that code matches, allowing one step of clock skew either
// way; ok=false if none. The caller rejects steps already used, so a code cannot be replayed.
func totpStep(secret, code string, now time.Time) (int64, bool) {
	base := now.Unix() / totpPeriod
	for _, d := range []int64{0, -1, 1} {
		step := base + d
		want, err := totp.GenerateCodeCustom(secret, time.Unix(step*totpPeriod, 0), totpOpts)
		if err == nil && len(code) == len(want) && subtle.ConstantTimeCompare([]byte(code), []byte(want)) == 1 {
			return step, true
		}
	}
	return 0, false
}
