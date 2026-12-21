package main

import (
	"bufio"
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

const peer = "evidence.ci.internal"
const maxArchive = 64 << 20
const maxReceipt = 5120

var invalid = errors.New("invalid evidence exchange")
var digest = regexp.MustCompile("^[0-9a-f]{64}$")
var tokenFormat = regexp.MustCompile("^[a-zA-Z0-9_-]+[.][a-zA-Z0-9_-]+[.][a-zA-Z0-9_-]+$")
var versionFormat = regexp.MustCompile("^[!-~]{1,256}$")

func readPEM(path, kind string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 16385))
	if err != nil || len(data) > 16384 || !bytes.HasPrefix(data, []byte("-----BEGIN "+kind+"-----")) {
		return nil, invalid
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != kind || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, invalid
	}
	return block.Bytes, nil
}

func config(cert *x509.Certificate) (*tls.Config, error) {
	key, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || key.Parameters() != mldsa.MLDSA65() || cert.SignatureAlgorithm != x509.MLDSA65 ||
		len(cert.DNSNames) != 1 || cert.DNSNames[0] != peer || !bytes.Equal(cert.RawIssuer, cert.RawSubject) ||
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		return nil, invalid
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{ServerName: peer, RootCAs: roots, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.PeerCertificates) != 1 || !bytes.Equal(state.PeerCertificates[0].Raw, cert.Raw) ||
				state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
				return invalid
			}
			return nil
		}}, nil
}

func receiptMessage(rawManifest []byte, receiptHash, version string) ([]byte, error) {
	var message bytes.Buffer
	message.WriteString("d0-ci-receipt-v1\n")
	encoder := json.NewEncoder(&message)
	encoder.SetEscapeHTML(false)
	payload := struct {
		Manifest json.RawMessage `json:"manifest"`
		Hash     string          `json:"receipt_sha256"`
		Version  string          `json:"version"`
	}{rawManifest, receiptHash, version}
	if err := encoder.Encode(payload); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(message.Bytes(), []byte("\n")), nil
}

func checkReceipt(raw, manifest []byte, archiveHash string, key *mldsa.PublicKey) (string, error) {
	fields := map[string]string{}
	d := json.NewDecoder(bytes.NewReader(raw))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return "", invalid
	}
	for d.More() {
		k, err := d.Token()
		name, ok := k.(string)
		if err != nil || !ok {
			return "", invalid
		}
		switch name {
		case "version", "signature", "sha256", "receipt_sha256":
		default:
			return "", invalid
		}
		if _, exists := fields[name]; exists {
			return "", invalid
		}
		var value string
		if err = d.Decode(&value); err != nil {
			return "", invalid
		}
		fields[name] = value
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || len(fields) != 4 {
		return "", invalid
	}
	if _, err = d.Token(); err != io.EOF {
		return "", invalid
	}
	if fields["sha256"] != archiveHash || !digest.MatchString(fields["receipt_sha256"]) || !versionFormat.MatchString(fields["version"]) {
		return "", invalid
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(fields["signature"])
	if err != nil || len(sig) != mldsa.MLDSA65().SignatureSize() || base64.StdEncoding.EncodeToString(sig) != fields["signature"] {
		return "", invalid
	}
	message, err := receiptMessage(manifest, fields["receipt_sha256"], fields["version"])
	if err != nil || mldsa.Verify(key, message, sig, nil) != nil {
		return "", invalid
	}
	return fields["receipt_sha256"], nil
}

// Bound the entire status/header/body before parsing peer-controlled data.
func response(connection io.Reader, request *http.Request) ([]byte, error) {
	input := bufio.NewReaderSize(io.LimitReader(connection, 16385), 16385)
	// net/http normalizes repeated equal Content-Length values. Reject all duplicates first.
	var head bytes.Buffer
	seen := map[string]bool{}
	for {
		line, err := input.ReadSlice('\n')
		if err != nil || head.Len()+len(line) > 8192 || !bytes.HasSuffix(line, []byte("\r\n")) {
			return nil, invalid
		}
		if head.Len() > 0 && len(line) > 2 {
			field, _, ok := strings.Cut(string(line), ":")
			field = strings.ToLower(field)
			if !ok || field != strings.TrimSpace(field) || seen[field] {
				return nil, invalid
			}
			seen[field] = true
		}
		head.Write(line)
		if len(line) == 2 {
			break
		}
	}
	wire := bufio.NewReader(io.MultiReader(&head, input))
	reply, err := http.ReadResponse(wire, request)
	if err != nil {
		return nil, invalid
	}
	defer reply.Body.Close()
	if reply.Proto != "HTTP/1.1" || reply.StatusCode != 200 || len(reply.TransferEncoding) != 0 || seen["transfer-encoding"] ||
		!seen["content-length"] || reply.ContentLength <= 0 || reply.ContentLength > maxReceipt || reply.Header.Get("Content-Type") != "application/json" {
		return nil, invalid
	}
	body, err := io.ReadAll(io.LimitReader(reply.Body, maxReceipt+1))
	if err != nil || int64(len(body)) != reply.ContentLength {
		return nil, invalid
	}
	if _, err := wire.ReadByte(); err != io.EOF {
		return nil, invalid
	}
	return body, nil
}

func exchange(raw net.Conn, conf *tls.Config, key *mldsa.PublicKey, token string, manifest, archive []byte, deadline time.Time) (string, error) {
	if err := raw.SetDeadline(deadline); err != nil {
		return "", err
	}
	conn := tls.Client(raw, conf)
	defer raw.Close()
	if err := conn.Handshake(); err != nil {
		return "", invalid
	}
	request, err := http.NewRequest("POST", "https://"+peer+"/v1/rescan", bytes.NewReader(archive))
	if err != nil {
		return "", err
	}
	request.Close = true
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/zip")
	request.Header.Set("X-Evidence-Manifest", base64.StdEncoding.EncodeToString(manifest))
	if err = request.Write(conn); err != nil {
		return "", invalid
	}
	rawReceipt, err := response(conn, request)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(archive)
	return checkReceipt(rawReceipt, manifest, hex.EncodeToString(sum[:]), key)
}

func run() error {
	if len(os.Args) != 3 {
		return invalid
	}
	certDER, err := readPEM(os.Args[1], "CERTIFICATE")
	if err != nil {
		return err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return err
	}
	conf, err := config(cert)
	if err != nil {
		return err
	}
	keyDER, err := readPEM(os.Args[2], "PUBLIC KEY")
	if err != nil {
		return err
	}
	parsed, err := x509.ParsePKIXPublicKey(keyDER)
	if err != nil {
		return err
	}
	key, ok := parsed.(*mldsa.PublicKey)
	if !ok || key.Parameters() != mldsa.MLDSA65() || key.Equal(cert.PublicKey) {
		return invalid
	}
	reader := bufio.NewReaderSize(os.Stdin, 24578)
	token, err := reader.ReadSlice('\n')
	if err != nil {
		return invalid
	}
	bearer := string(token[:len(token)-1])
	if !tokenFormat.MatchString(bearer) {
		return invalid
	}
	line, err := reader.ReadSlice('\n')
	if err != nil || len(line) > 2049 {
		return invalid
	}
	manifest := bytes.Clone(line[:len(line)-1])
	archive, err := io.ReadAll(io.LimitReader(reader, maxArchive+1))
	if err != nil || len(archive) == 0 || len(archive) > maxArchive || !json.Valid(manifest) {
		return invalid
	}
	deadline := time.Now().Add(180 * time.Second)
	listener, err := net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6unspecified, Port: 19871})
	if err != nil {
		return err
	}
	defer listener.Close()
	if err := listener.SetDeadline(deadline); err != nil {
		return err
	}
	for attempt := 0; attempt < 3; attempt++ {
		conn, err := listener.AcceptTCP()
		if err != nil {
			return err
		}
		receipt, err := exchange(conn, conf, key, bearer, manifest, archive, deadline)
		conn.Close()
		if err == nil {
			fmt.Println(receipt)
			return nil
		}
	}
	return invalid
}

func main() {
	if run() != nil {
		fmt.Fprintln(os.Stderr, "Evidence transfer failed")
		os.Exit(1)
	}
}
