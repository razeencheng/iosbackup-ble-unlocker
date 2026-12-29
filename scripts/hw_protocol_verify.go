// Standalone zero-dependency Go verifier for Auto-Authorization Protocol v1
// against a real ESP32-C3/S3 Unlock Companion over pinned-SPKI HTTPS.
// Never logs share_b, hmac_secret, or passcode.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type PairingBundle struct {
	SchemaVersion int    `json:"schema_version"`
	Receiver      string `json:"receiver"`
	Endpoint      string `json:"endpoint"`
	TLSMode       string `json:"tls_mode"`
	SPKISHA256    string `json:"spki_sha256"`
	ReplayMode    string `json:"replay_mode"`
	DeviceIDHash  string `json:"device_id_hash"`
	KeyID         string `json:"key_id"`
	PasscodeMode  string `json:"passcode_mode"`
	ShareB        string `json:"share_b"`
	HMACSecret    string `json:"hmac_secret"`
}

func parseSPKI(pin string) ([]byte, error) {
	if !strings.HasPrefix(pin, "sha256:") {
		return nil, errors.New("spki_sha256 must start with sha256:")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(pin, "sha256:"))
	if err != nil || len(raw) != 32 {
		return nil, errors.New("invalid spki_sha256 base64")
	}
	return raw, nil
}

func parseWHSec(whsec string) ([]byte, error) {
	if !strings.HasPrefix(whsec, "whsec_") {
		return nil, errors.New("hmac_secret must start with whsec_")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(strings.TrimPrefix(whsec, "whsec_"))
	if err != nil || len(raw) < 24 {
		return nil, errors.New("invalid hmac_secret")
	}
	return raw, nil
}

func newMsgID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "msg_" + hex.EncodeToString(b[:])
}

func sign(id string, ts int64, body, secret []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(id))
	mac.Write([]byte("."))
	mac.Write([]byte(strconv.FormatInt(ts, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

type Verifier struct {
	bundle PairingBundle
	secret []byte
	client *http.Client
}

func newVerifier(b PairingBundle) (*Verifier, error) {
	pin, err := parseSPKI(b.SPKISHA256)
	if err != nil {
		return nil, err
	}
	sec, err := parseWHSec(b.HMACSecret)
	if err != nil {
		return nil, err
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no peer certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return err
			}
			sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
				return fmt.Errorf("SPKI pin mismatch")
			}
			return nil
		},
	}
	return &Verifier{
		bundle: b,
		secret: sec,
		client: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (v *Verifier) doSigned(method, path string, payload any, shareHdr string) (int, []byte, error) {
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil {
			return 0, nil, err
		}
	}
	id := newMsgID()
	ts := time.Now().Unix()
	sig := sign(id, ts, body, v.secret)

	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, strings.TrimRight(v.bundle.Endpoint, "/")+path, reader)
	if err != nil {
		return 0, nil, err
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-IOSBK-Protocol-Version", "1")
	req.Header.Set("webhook-id", id)
	req.Header.Set("webhook-timestamp", strconv.FormatInt(ts, 10))
	req.Header.Set("webhook-signature", sig)
	if shareHdr != "" {
		req.Header.Set("X-IOSBK-Auth-Share", shareHdr)
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	return resp.StatusCode, raw, err
}

func (v *Verifier) challenge() (string, error) {
	code, raw, err := v.doSigned(http.MethodPost, "/v1/auth/challenge", map[string]any{
		"device_id_hash": v.bundle.DeviceIDHash,
	}, "")
	if err != nil {
		return "", err
	}
	if code != 200 {
		return "", fmt.Errorf("challenge HTTP %d: %s", code, string(raw))
	}
	var out struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || out.Challenge == "" {
		return "", fmt.Errorf("bad challenge response: %s", string(raw))
	}
	return out.Challenge, nil
}

func main() {
	bundlePath := flag.String("bundle", "", "Path to desensitized Pairing Bundle JSON")
	action := flag.String("action", "status", "Action: status | unlock-confirm | unlock-abort | confirm-only | bad-pin")
	jobID := flag.String("job", "", "Optional job_id override")
	flag.Parse()

	if *bundlePath == "" {
		fmt.Fprintln(os.Stderr, "Usage: go run scripts/hw_protocol_verify.go --bundle <path> --action <status|unlock-confirm|unlock-abort|confirm-only|bad-pin>")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*bundlePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read bundle: %v\n", err)
		os.Exit(1)
	}
	var b PairingBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		fmt.Fprintf(os.Stderr, "parse bundle: %v\n", err)
		os.Exit(1)
	}

	if *action == "bad-pin" {
		b.SPKISHA256 = "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
		v, _ := newVerifier(b)
		_, _, err := v.doSigned(http.MethodGet, "/v1/status", nil, "")
		if err != nil {
			fmt.Printf("[PASS] Wrong SPKI pin cleanly rejected: %v\n", err)
			return
		}
		fmt.Fprintln(os.Stderr, "[FAIL] Wrong SPKI pin was unexpectedly accepted!")
		os.Exit(1)
	}

	v, err := newVerifier(b)
	if err != nil {
		fmt.Fprintf(os.Stderr, "init verifier: %v\n", err)
		os.Exit(1)
	}

	jid := *jobID
	if jid == "" {
		jid = fmt.Sprintf("job-hw-%d", time.Now().Unix())
	}

	switch *action {
	case "status":
		code, body, err := v.doSigned(http.MethodGet, "/v1/status", nil, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "GET /v1/status error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("GET /v1/status -> HTTP %d\n%s\n", code, string(body))

	case "unlock-confirm":
		ch, err := v.challenge()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		code, body, err := v.doSigned(http.MethodPost, "/v1/auth/unlock", map[string]any{
			"event":                     "auth.request",
			"protocol_version":          1,
			"challenge":                 ch,
			"job_id":                    jid,
			"device_id_hash":            b.DeviceIDHash,
			"key_id":                    b.KeyID,
			"trigger_mode":              "automatic",
			"authorization_timeout_sec": 300,
		}, "v1,"+b.ShareB)
		if err != nil {
			fmt.Fprintf(os.Stderr, "POST /v1/auth/unlock error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("POST /v1/auth/unlock -> HTTP %d\n%s\n", code, string(body))
		if code != 200 && code != 202 {
			os.Exit(1)
		}
		ch2, err := v.challenge()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		c2, b2, err := v.doSigned(http.MethodPost, "/v1/auth/confirmed", map[string]any{
			"event":            "auth.confirmed",
			"protocol_version": 1,
			"challenge":        ch2,
			"job_id":           jid,
			"device_id_hash":   b.DeviceIDHash,
			"trigger":          "transfer_started",
		}, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "POST /v1/auth/confirmed error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("POST /v1/auth/confirmed -> HTTP %d\n%s\n", c2, string(b2))

	case "unlock-abort":
		ch, err := v.challenge()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		code, body, err := v.doSigned(http.MethodPost, "/v1/auth/unlock", map[string]any{
			"event":                     "auth.request",
			"protocol_version":          1,
			"challenge":                 ch,
			"job_id":                    jid,
			"device_id_hash":            b.DeviceIDHash,
			"key_id":                    b.KeyID,
			"trigger_mode":              "automatic",
			"authorization_timeout_sec": 300,
		}, "v1,"+b.ShareB)
		if err != nil {
			fmt.Fprintf(os.Stderr, "POST /v1/auth/unlock error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("POST /v1/auth/unlock -> HTTP %d\n%s\n", code, string(body))
		ch2, err := v.challenge()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		c2, b2, err := v.doSigned(http.MethodPost, "/v1/auth/aborted", map[string]any{
			"event":            "auth.aborted",
			"protocol_version": 1,
			"challenge":        ch2,
			"job_id":           jid,
			"device_id_hash":   b.DeviceIDHash,
			"reason":           "device_locked",
		}, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "POST /v1/auth/aborted error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("POST /v1/auth/aborted -> HTTP %d\n%s\n", c2, string(b2))

	case "confirm-only":
		ch, err := v.challenge()
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(1)
		}
		code, body, err := v.doSigned(http.MethodPost, "/v1/auth/confirmed", map[string]any{
			"event":            "auth.confirmed",
			"protocol_version": 1,
			"challenge":        ch,
			"job_id":           jid,
			"device_id_hash":   b.DeviceIDHash,
			"trigger":          "transfer_started",
		}, "")
		if err != nil {
			fmt.Fprintf(os.Stderr, "POST /v1/auth/confirmed error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("POST /v1/auth/confirmed -> HTTP %d\n%s\n", code, string(body))

	default:
		fmt.Fprintf(os.Stderr, "Unknown action: %s\n", *action)
		os.Exit(2)
	}
}
