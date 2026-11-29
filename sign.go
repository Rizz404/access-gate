package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Release signing: CI signs the binary with GATE_SIGNING_KEY (a GitHub secret) and uploads the
// ".sig"; a server with GATE_UPDATE_PUBKEY refuses binaries whose signature does not verify.
// This stops a replaced release asset or a leaked release token. It does not stop someone who
// controls the repo's workflows, since CI holds the private key.

func parseKey(s string, size int) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != size {
		return nil, fmt.Errorf("key must be base64 of %d bytes", size)
	}
	return b, nil
}

func parsePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := parseKey(s, ed25519.PublicKeySize)
	return ed25519.PublicKey(b), err
}

func signBytes(privB64 string, data []byte) (string, error) {
	b, err := parseKey(privB64, ed25519.PrivateKeySize)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.PrivateKey(b), data)), nil
}

func verifySig(pub ed25519.PublicKey, data, sigFile []byte) error {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sigFile)))
	if err != nil || !ed25519.Verify(pub, data, sig) {
		return errors.New("signature invalid")
	}
	return nil
}

// signCommand handles `access-gate keygen` and `access-gate sign FILE`; ok=false if neither.
func signCommand(args []string) (bool, error) {
	if len(args) == 0 {
		return false, nil
	}
	switch args[0] {
	case "keygen":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return true, err
		}
		fmt.Printf("GATE_SIGNING_KEY=%s\nGATE_UPDATE_PUBKEY=%s\n",
			base64.StdEncoding.EncodeToString(priv), base64.StdEncoding.EncodeToString(pub))
		return true, nil
	case "sign":
		if len(args) != 2 {
			return true, errors.New("usage: GATE_SIGNING_KEY=... access-gate sign FILE > FILE.sig")
		}
		data, err := os.ReadFile(args[1])
		if err != nil {
			return true, err
		}
		sig, err := signBytes(os.Getenv("GATE_SIGNING_KEY"), data)
		if err != nil {
			return true, fmt.Errorf("GATE_SIGNING_KEY: %w", err)
		}
		fmt.Println(sig)
		return true, nil
	}
	return false, nil
}
