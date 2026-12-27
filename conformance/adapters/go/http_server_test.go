package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/tempoxyz/mpp-go/pkg/mpp"
)

func TestHTTPServerSettlesOnceAndDeclines(t *testing.T) {
	handler, err := newHTTPServerHandler(httpServerInput{
		Realm:     "pairs.conformance",
		SecretKey: "pair-conformance-secret-key-32-bytes-minimum",
		Routes: []httpServerRoute{{
			Path: "/paid",
			Offers: []httpServerOffer{{
				Method:  "tempo",
				Intent:  "charge",
				Request: map[string]string{"amount": "1000", "currency": "USD", "recipient": "merchant"},
				Expires: "2099-01-01T00:00:00Z",
			}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func(path, authorization string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	pay := func(signature string) string {
		unpaid := get("/paid", "")
		if unpaid.Code != http.StatusPaymentRequired {
			t.Fatalf("unpaid status = %d, want 402", unpaid.Code)
		}
		challenge, err := mpp.ParseChallenge(unpaid.Header().Get("WWW-Authenticate"))
		if err != nil {
			t.Fatal(err)
		}
		authorization, err := mpp.FormatCredential(&mpp.Credential{
			Challenge: challenge.ToEcho(),
			Payload:   map[string]any{"type": "transaction", "signature": signature},
		})
		if err != nil {
			t.Fatal(err)
		}
		return authorization
	}

	if got := get("/missing", "").Code; got != http.StatusNotFound {
		t.Fatalf("unknown route status = %d, want 404", got)
	}
	authorization := pay("0xabc")
	paid := get("/paid", authorization)
	if paid.Code != http.StatusOK || paid.Header().Get("Payment-Receipt") == "" {
		t.Fatalf("paid status = %d, receipt %q", paid.Code, paid.Header().Get("Payment-Receipt"))
	}
	receipt, err := mpp.ParseReceipt(paid.Header().Get("Payment-Receipt"))
	if err != nil || receipt.Reference != "ref-0xabc" {
		t.Fatalf("receipt = %+v, err %v", receipt, err)
	}
	// mpp-go 0.11 answers a replayed credential with 402 invalid-challenge and a fresh challenge.
	if got := get("/paid", authorization).Code; got != http.StatusPaymentRequired {
		t.Fatalf("replayed status = %d, want 402", got)
	}
	if got := get("/paid", pay("0xdecline")).Code; got != http.StatusPaymentRequired {
		t.Fatalf("declined status = %d, want 402", got)
	}
}

func TestHTTPServerCountersAndGoneRoute(t *testing.T) {
	handler, err := newHTTPServerHandler(httpServerInput{
		Realm:     "pairs.conformance",
		SecretKey: "pair-conformance-secret-key-32-bytes-minimum",
		Routes: []httpServerRoute{{
			Path: "/gone",
			Offers: []httpServerOffer{{
				Method:  "tempo",
				Intent:  "charge",
				Request: map[string]string{"amount": "1000", "currency": "USD", "recipient": "merchant"},
				Expires: "2099-01-01T00:00:00Z",
			}},
			GonePaidRequests: 1,
		}, {
			Path: "/paid",
			Offers: []httpServerOffer{{
				Method:  "tempo",
				Intent:  "charge",
				Request: map[string]string{"amount": "1000", "currency": "USD", "recipient": "merchant"},
				Expires: "2099-01-01T00:00:00Z",
			}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func(path, authorization string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1"+path, nil)
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	credential := func(path, signature string) string {
		challenge, err := mpp.ParseChallenge(get(path, "").Header().Get("WWW-Authenticate"))
		if err != nil {
			t.Fatal(err)
		}
		authorization, err := mpp.FormatCredential(&mpp.Credential{
			Challenge: challenge.ToEcho(),
			Payload:   map[string]any{"type": "transaction", "signature": signature},
		})
		if err != nil {
			t.Fatal(err)
		}
		return authorization
	}
	counters := func() map[string]int {
		var value map[string]int
		if err := json.NewDecoder(get(countersPath, "").Body).Decode(&value); err != nil {
			t.Fatal(err)
		}
		return value
	}

	// A declined credential fails validation, so it gets the SDK's 402, not the 404.
	if got := get("/gone", credential("/gone", "0xdecline")).Code; got != http.StatusPaymentRequired {
		t.Fatalf("declined status = %d, want 402", got)
	}
	authorization := credential("/gone", "0xabc")
	gone := get("/gone", authorization)
	if gone.Code != http.StatusNotFound || gone.Header().Get("WWW-Authenticate") != "" || gone.Header().Get("Payment-Receipt") != "" {
		t.Fatalf("gone status = %d, headers %v", gone.Code, gone.Header())
	}
	if got := counters(); got["handled"] != 0 || got["settled"] != 0 {
		t.Fatalf("counters after gone = %v", got)
	}
	if got := get("/gone", authorization).Code; got != http.StatusOK {
		t.Fatalf("paid again status = %d, want 200", got)
	}

	// Concurrent copies of one credential settle once and deliver once.
	parallel := credential("/paid", "0xdef")
	var wg sync.WaitGroup
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			get("/paid", parallel)
		}()
	}
	wg.Wait()
	if got := counters(); got["handled"] != 2 || got["settled"] != 2 {
		t.Fatalf("counters = %v, want handled 2 and settled 2", got)
	}
}

func TestHTTPServerGoneRouteChecksBodyDigest(t *testing.T) {
	handler, err := newHTTPServerHandler(httpServerInput{
		Realm:     "pairs.conformance",
		SecretKey: "pair-conformance-secret-key-32-bytes-minimum",
		Routes: []httpServerRoute{{
			Path: "/gone",
			Offers: []httpServerOffer{{
				Method:  "tempo",
				Intent:  "charge",
				Request: map[string]string{"amount": "1000", "currency": "USD", "recipient": "merchant"},
				Expires: "2099-01-01T00:00:00Z",
			}},
			GonePaidRequests: 1,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	post := func(body, authorization string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/gone", strings.NewReader(body))
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	challenge, err := mpp.ParseChallenge(post("hello", "").Header().Get("WWW-Authenticate"))
	if err != nil {
		t.Fatal(err)
	}
	if challenge.Digest == "" {
		t.Fatal("challenge binds no body digest")
	}
	authorization, err := mpp.FormatCredential(&mpp.Credential{
		Challenge: challenge.ToEcho(),
		Payload:   map[string]any{"type": "transaction", "signature": "0xabc"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// A body that does not match the challenge's digest gets the SDK's 402 and takes no gone slot.
	if got := post("tampered", authorization).Code; got != http.StatusPaymentRequired {
		t.Fatalf("digest mismatch status = %d, want 402", got)
	}
	if got := post("hello", authorization).Code; got != http.StatusNotFound {
		t.Fatalf("gone status = %d, want 404", got)
	}
	if got := post("hello", authorization).Code; got != http.StatusOK {
		t.Fatalf("paid again status = %d, want 200", got)
	}
}

func TestHTTPServerOffersUnknownClientIntent(t *testing.T) {
	handler, err := newHTTPServerHandler(httpServerInput{
		Realm:     "pairs.conformance",
		SecretKey: "pair-conformance-secret-key-32-bytes-minimum",
		Routes: []httpServerRoute{{Path: "/authorize", Offers: []httpServerOffer{{
			Method: "tempo", Intent: "authorize", Request: map[string]string{"amount": "1000", "currency": "USD", "recipient": "merchant"},
			Expires: "2099-01-01T00:00:00Z",
		}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/authorize", nil))
	challenge, err := mpp.ParseChallenge(recorder.Header().Get("WWW-Authenticate"))
	if err != nil {
		t.Fatal(err)
	}
	if recorder.Code != http.StatusPaymentRequired || challenge.Intent != "authorize" {
		t.Fatalf("got status %d and intent %q", recorder.Code, challenge.Intent)
	}
}
