package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/tempoxyz/mpp-go/pkg/mpp"
)

func TestRunHTTPPaymentRequest(t *testing.T) {
	var challenge *mpp.Challenge
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		if r.Header.Get("Authorization") == "" {
			header, err := mpp.FormatChallenge(challenge)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("WWW-Authenticate", header)
			w.WriteHeader(http.StatusPaymentRequired)
			return
		}

		credential, err := mpp.ParseCredential(r.Header.Get("Authorization"))
		if err != nil || credential.Payload["signature"] != "0xabc" || credential.Source != "did:key:payer" {
			http.Error(w, "invalid credential", http.StatusBadRequest)
			return
		}
		w.Header().Set("Payment-Receipt", "receipt")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer server.Close()

	serverURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err = mpp.NewChallengeWithError("secret", serverURL.Host, "tempo", "charge", map[string]any{"amount": "100"})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"prompt":"hello"}`
	response := runHTTPPaymentRequest(marshalRequest(t, httpPaymentRequest{
		URL:     server.URL,
		Method:  http.MethodPost,
		Headers: map[string]string{"Content-Type": "application/json"},
		Body:    &body,
		Payment: httpPayment{
			Payload: map[string]any{"type": "transaction", "signature": "0xabc"},
			Source:  json.RawMessage(`"did:key:payer"`),
		},
		Mode: "payment",
	}))

	if !response.OK {
		t.Fatalf("runHTTPPaymentRequest() error = %#v", response.Error)
	}
	value := response.Value.(map[string]any)
	if value["status"] != http.StatusOK {
		t.Fatalf("status = %v, want %d", value["status"], http.StatusOK)
	}
	if len(bodies) != 2 || bodies[0] != body || bodies[1] != body {
		t.Fatalf("request bodies = %#v, want preserved %q", bodies, body)
	}
	header := value["headers"].(map[string]string)
	if header["Payment-Receipt"] != "receipt" {
		t.Fatalf("Payment-Receipt = %q, want receipt", header["Payment-Receipt"])
	}
}

func TestRunHTTPPaymentRequestPlainDoesNotAuthorize(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("plain request sent Authorization")
		}
		w.WriteHeader(http.StatusPaymentRequired)
	}))
	defer server.Close()

	response := runHTTPPaymentRequest(marshalRequest(t, newHTTPPaymentRequest(server.URL, "plain")))
	if !response.OK {
		t.Fatalf("runHTTPPaymentRequest() error = %#v", response.Error)
	}
	if status := response.Value.(map[string]any)["status"]; status != http.StatusPaymentRequired {
		t.Fatalf("status = %v, want %d", status, http.StatusPaymentRequired)
	}
}

func TestRunHTTPPaymentRequestRejectsCrossOriginRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("redirect target should not receive request")
	}))
	defer target.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer origin.Close()

	response := runHTTPPaymentRequest(marshalRequest(t, newHTTPPaymentRequest(origin.URL, "payment")))
	if response.OK || response.Error == nil {
		t.Fatalf("runHTTPPaymentRequest() = %#v, want http_error", response)
	}
	if response.Error.Type != "http_error" || !strings.Contains(response.Error.Message, "Refusing to send payment credential across redirect") {
		t.Fatalf("error = %#v, want normalized redirect error", response.Error)
	}
}

func TestRunHTTPPaymentRequestRejectsUnsupportedMode(t *testing.T) {
	response := runHTTPPaymentRequest(marshalRequest(t, newHTTPPaymentRequest("https://example.com", "unsupported")))
	if response.OK || response.Error == nil || response.Error.Type != "unsupported_operation" {
		t.Fatalf("runHTTPPaymentRequest() = %#v, want unsupported_operation", response)
	}
}

func newHTTPPaymentRequest(rawURL, mode string) httpPaymentRequest {
	return httpPaymentRequest{
		URL:     rawURL,
		Method:  http.MethodGet,
		Headers: map[string]string{},
		Mode:    mode,
	}
}

func marshalRequest(t *testing.T, request httpPaymentRequest) json.RawMessage {
	t.Helper()
	encoded, err := json.Marshal(request)
	if err != nil {
		t.Fatal(fmt.Errorf("marshal request: %w", err))
	}
	return encoded
}

func TestGenerateConformanceChallengeIDRejectsNullOpaque(t *testing.T) {
	secret := strings.Repeat("s", minimumSecretKeyBytes)
	nullOpaque := base64.RawURLEncoding.EncodeToString([]byte("null"))
	if _, err := generateConformanceChallengeID(secret, "api", "tempo", "charge", map[string]any{}, "", "", "", nullOpaque); err == nil {
		t.Fatal("expected an error for a JSON null opaque")
	}
	emptyOpaque := base64.RawURLEncoding.EncodeToString([]byte("{}"))
	if _, err := generateConformanceChallengeID(secret, "api", "tempo", "charge", map[string]any{}, "", "", "", emptyOpaque); err != nil {
		t.Fatalf("empty opaque map should be accepted: %v", err)
	}
}

// The issuer's opaque encoding (here mppx's insertion order, not sorted)
// must come back unchanged so a client can echo it in the Credential.
func TestWireOpaquePreservesIssuerEncoding(t *testing.T) {
	opaque := base64.RawURLEncoding.EncodeToString([]byte(`{"_mppx_scope":"GET /paid","_mppx_nonce":"0x01"}`))
	header := fmt.Sprintf(`Payment id="ch", realm="api.example.com", method="tempo", intent="charge", request="e30", opaque="%s"`, opaque)
	challenge, err := mpp.ParseChallenge(header)
	if err != nil {
		t.Fatal(err)
	}
	got, err := wireOpaque(challenge)
	if err != nil {
		t.Fatal(err)
	}
	if got != opaque {
		t.Fatalf("wireOpaque = %q, want %q", got, opaque)
	}
}

// ParseChallenge accepts characters above U+00FF that FormatChallenge
// refuses to write; reading opaque must not fail such a challenge.
func TestWireOpaqueAcceptsCharactersAboveLatin1(t *testing.T) {
	opaque := base64.RawURLEncoding.EncodeToString([]byte(`{"k":"v"}`))
	header := fmt.Sprintf(`Payment id="Ā", realm="r—", method="tempo", intent="chargeĀ", request="e30", opaque="%s"`, opaque)
	challenge, err := mpp.ParseChallenge(header)
	if err != nil {
		t.Fatal(err)
	}
	got, err := wireOpaque(challenge)
	if err != nil {
		t.Fatal(err)
	}
	if got != opaque {
		t.Fatalf("wireOpaque = %q, want %q", got, opaque)
	}
}

func TestWireOpaqueIgnoresOpaqueTextInsideOtherParams(t *testing.T) {
	opaque := base64.RawURLEncoding.EncodeToString([]byte(`{"_mppx_scope":"GET /paid"}`))
	header := fmt.Sprintf(`Payment id="ch", realm="x opaque=", method="tempo", intent="charge", request="e30", description="a, opaque=\"y\"", opaque="%s"`, opaque)
	challenge, err := mpp.ParseChallenge(header)
	if err != nil {
		t.Fatal(err)
	}
	got, err := wireOpaque(challenge)
	if err != nil {
		t.Fatal(err)
	}
	if got != opaque {
		t.Fatalf("wireOpaque = %q, want %q", got, opaque)
	}
}
