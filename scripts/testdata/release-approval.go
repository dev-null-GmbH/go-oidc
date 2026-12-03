// Create a synthetic one-use release approval, keeping the private key in memory.
package main

import (
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"os"
)

func main() {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		panic(err)
	}
	if err := os.WriteFile(os.Args[1], pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
		panic(err)
	}
	payload, err := io.ReadAll(os.Stdin)
	if err != nil {
		panic(err)
	}
	signature, err := key.Sign(nil, payload, nil)
	if err != nil {
		panic(err)
	}
	fmt.Print(base64.StdEncoding.EncodeToString(signature))
}
