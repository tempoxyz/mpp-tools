package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"

	"github.com/tempoxyz/mpp-go/pkg/mpp"
	"github.com/tempoxyz/mpp-go/pkg/server"
	"github.com/tempoxyz/mpp-go/pkg/tempo"
	tempoclient "github.com/tempoxyz/mpp-go/pkg/tempo/client"
	charge "github.com/tempoxyz/mpp-go/pkg/tempo/server"
)

// raceResult is one server's answer to the shared credential.
type raceResult struct {
	Status  int  `json:"status"`
	Receipt bool `json:"receipt"`
}

// runTempoChargeRaceNode stands for two mpp-go servers behind a load balancer
// sharing one tempo.MemoryStore: each has its own Tempo charge method, Mpp
// engine and ChargeMiddleware with the same secret key and realm. Instance A
// issues the challenge, mpp-go's client Tempo charge pays it as the fixed payer
// on the local node at rpcUrl (in push mode it broadcasts the payment), and both
// handlers get the same credential. POST, without a body digest, so neither
// handler recovers a settled payment's receipt for a credential sent again.
func runTempoChargeRaceNode(raw json.RawMessage, external bool) adapterResponse {
	var input struct {
		Authorization string `json:"authorization"`
		RPCURL        string `json:"rpcUrl"`
		Mode          string `json:"mode"`
		Order         string `json:"order"`
		Recipient     string `json:"recipient"`
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "verification_error", Message: err.Error()}}
	}
	fail := func(err error) adapterResponse {
		return adapterResponse{OK: false, Error: &adapterError{Type: "verification_error", Message: err.Error()}}
	}
	store := tempo.NewMemoryStore()
	instance := func() (http.Handler, error) {
		method, err := charge.New(charge.Config{
			Currencies:     []string{"0x20c0000000000000000000000000000000000000"},
			Recipient:      input.Recipient,
			Decimals:       6,
			ChainID:        1337,
			SupportedModes: []tempo.ChargeMode{tempo.ChargeMode(input.Mode)},
			RPCURL:         input.RPCURL,
			Store:          store,
		})
		if err != nil {
			return nil, err
		}
		payments, err := server.New(method, "shop.example", "synthetic-conformance-local-test-only")
		if err != nil {
			return nil, err
		}
		paid := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
		return server.ChargeMiddleware(payments, server.ChargeParams{Amount: "0.001"})(paid), nil
	}
	a, err := instance()
	if err != nil {
		return fail(err)
	}
	b, err := instance()
	if err != nil {
		return fail(err)
	}
	const url = "https://shop.example/paid"
	serve := func(handler http.Handler, authorization string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, url, nil)
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}

	if external {
		if input.Authorization == "" {
			r := serve(a, "")
			return adapterResponse{OK: true, Value: map[string]any{"status": r.Code, "challenge": r.Header().Get("WWW-Authenticate")}}
		}
		present := func(h http.Handler) map[string]any {
			r := serve(h, input.Authorization)
			return map[string]any{"status": r.Code, "receipt": r.Header().Get("Payment-Receipt")}
		}
		first := present(a)
		if first["status"] != http.StatusOK {
			return adapterResponse{OK: true, Value: map[string]any{"first": first}}
		}
		return adapterResponse{OK: true, Value: map[string]any{"first": first, "replay": present(b)}}
	}
	issued := serve(a, "")
	if issued.Code != http.StatusPaymentRequired {
		return fail(errUnexpected("expected a challenge"))
	}
	challenge, err := mpp.ParseChallenge(issued.Header().Get("WWW-Authenticate"))
	if err != nil {
		return fail(err)
	}
	client, err := tempoclient.New(tempoclient.Config{
		PrivateKey:    tempoClientPrivateKey,
		RPCURL:        input.RPCURL,
		PaymentPolicy: func(context.Context, tempo.ChargeRequest) error { return nil },
	})
	if err != nil {
		return fail(err)
	}
	credential, err := client.CreateCredential(context.Background(), challenge)
	if err != nil {
		return fail(err)
	}
	authorization, err := mpp.FormatCredential(credential)
	if err != nil {
		return fail(err)
	}
	results := make([]raceResult, 2)
	present := func(i int, handler http.Handler) {
		recorder := serve(handler, authorization)
		results[i] = raceResult{Status: recorder.Code, Receipt: recorder.Header().Get("Payment-Receipt") != ""}
	}
	if input.Order == "concurrent" {
		var wg sync.WaitGroup
		for i, handler := range []http.Handler{a, b} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				present(i, handler)
			}()
		}
		wg.Wait()
	} else {
		present(0, a)
		present(1, b)
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Status < results[j].Status })
	return adapterResponse{OK: true, Value: map[string]any{"results": results}}
}

// errUnexpected is an unexpected server answer.
type errUnexpected string

func (e errUnexpected) Error() string { return string(e) }
