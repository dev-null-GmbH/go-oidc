//go:build ignore

// Prepare or verify the maintainer's ML-DSA-65 approval for a governed release.
package main

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	validTag    = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+-d0\.[1-9][0-9]*$`)
	validCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

const marker = "D0-Release-ML-DSA-65: "

// These are the named maintainers in the governed tag creation ruleset.
var fingerprintVariables = map[string]string{
	"greg6775":     "GO_OIDC_RELEASE_GREG6775_PQ_SHA256",
	"Schlauer-Hax": "GO_OIDC_RELEASE_SCHLAUER_HAX_PQ_SHA256",
}

func approval(tag, commit, login string) ([]byte, error) {
	if !validTag.MatchString(tag) || !validCommit.MatchString(commit) || fingerprintVariables[login] == "" {
		return nil, errors.New("invalid release approval identity")
	}
	return fmt.Appendf(nil, "d0.release-approval.v1\ngithub.com/dev-null-GmbH/go-oidc\nrefs/tags/%s\n%s\n%s\n", tag, commit, login), nil
}

func verify(tag, commit, keyDirectory string) error {
	const maxTag = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxTag+1))
	if err != nil || len(raw) > maxTag {
		return errors.New("cannot read bounded release tag")
	}
	_, message, ok := bytes.Cut(raw, []byte("\n\n"))
	if !ok {
		return errors.New("missing tag message")
	}
	var proof []string
	for line := range strings.SplitSeq(string(message), "\n") {
		if text, found := strings.CutPrefix(line, marker); found {
			if proof != nil {
				return errors.New("ambiguous release approval")
			}
			proof = strings.Split(text, " ")
		}
	}
	if len(proof) != 2 {
		return errors.New("expected one ML-DSA-65 maintainer approval")
	}
	payload, err := approval(tag, commit, proof[0])
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(proof[1])
	if err != nil {
		return errors.New("invalid signature encoding")
	}
	rawKey, err := os.ReadFile(filepath.Join(keyDirectory, proof[0]+".pem"))
	if err != nil {
		return errors.New("no enrolled ML-DSA-65 release key for maintainer")
	}
	block, rest := pem.Decode(rawKey)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("invalid release public key")
	}
	digest := sha256.Sum256(block.Bytes)
	if os.Getenv(fingerprintVariables[proof[0]]) != hex.EncodeToString(digest[:]) {
		return errors.New("release public key is not independently pinned for maintainer")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return errors.New("invalid release public key")
	}
	pub, ok := parsed.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		return errors.New("release key must use ML-DSA-65")
	}
	return mldsa.Verify(pub, payload, sig, nil)
}

func main() {
	if len(os.Args) != 5 {
		fmt.Fprintln(os.Stderr, "usage: release-tag-approval input TAG COMMIT LOGIN | verify TAG COMMIT TRUSTED_KEY_DIRECTORY")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "input":
		var payload []byte
		payload, err = approval(os.Args[2], os.Args[3], os.Args[4])
		if err == nil {
			_, err = os.Stdout.Write(payload)
		}
	case "verify":
		err = verify(os.Args[2], os.Args[3], os.Args[4])
	default:
		err = errors.New("unknown release approval operation")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
