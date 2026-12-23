package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/tempoxyz/mpp-go/pkg/client"
	"github.com/tempoxyz/mpp-go/pkg/mpp"
	"github.com/tempoxyz/mpp-go/pkg/tempo"
	tempoclient "github.com/tempoxyz/mpp-go/pkg/tempo/client"
)

type adapterEffects struct {
	Credentials int64 `json:"credentials"`
}

type tempoChargeNodePolicy struct {
	Currencies      []string `json:"currencies"`
	MaxAtomicAmount string   `json:"maxAtomicAmount"`
}

// tempoChargePaymentPolicy maps a client policy onto mpp-go's PaymentPolicy.
// mpp-go refuses nonzero payments without a policy: without one in the input,
// allow every payment, as a client without spending limits does in mppx. A
// policy maps to MaxAtomicAmount, which also pins the currency.
func tempoChargePaymentPolicy(input *tempoChargeNodePolicy) (func(context.Context, tempo.ChargeRequest) error, *adapterError) {
	if input == nil {
		return func(context.Context, tempo.ChargeRequest) error { return nil }, nil
	}
	if len(input.Currencies) != 1 || input.MaxAtomicAmount == "" {
		return nil, &adapterError{Type: "unsupported_operation", Message: "mpp-go's MaxAtomicAmount policy takes one currency and a limit"}
	}
	limit, ok := new(big.Int).SetString(input.MaxAtomicAmount, 10)
	if !ok {
		return nil, &adapterError{Type: "unknown_error", Message: "invalid maxAtomicAmount"}
	}
	return tempoclient.MaxAtomicAmount(input.Currencies[0], limit), nil
}

// countingTempoMethod counts the credentials CreateCredential creates; a call
// the method refuses (such as one outside its payment policy) creates none.
// It embeds the SDK's *tempoclient.Method, so every other method it has (CanHandleChallenge,
// ValidateOrigin, and the payment-resume and fee hooks mpp-go's client finds
// by type assertion) is promoted unchanged and the client treats the wrapper
// as it treats the method.
type countingTempoMethod struct {
	*tempoclient.Method
	calls *atomic.Int64
}

func (m countingTempoMethod) CreateCredential(ctx context.Context, challenge *mpp.Challenge) (*mpp.Credential, error) {
	credential, err := m.Method.CreateCredential(ctx, challenge)
	if err == nil {
		m.calls.Add(1)
	}
	return credential, err
}

// runTempoChargeHTTPNode sends one request through mpp-go's payment-aware
// HTTP client with its real Tempo charge method against the local node at
// rpcUrl, and reports how many credentials the method created.
func runTempoChargeHTTPNode(raw json.RawMessage) adapterResponse {
	var input struct {
		URL    string                 `json:"url"`
		Method string                 `json:"method"`
		Body   *string                `json:"body"`
		Mode   string                 `json:"mode"`
		Policy *tempoChargeNodePolicy `json:"policy"`
		RPCURL string                 `json:"rpcUrl"`
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
	}
	policy, policyErr := tempoChargePaymentPolicy(input.Policy)
	if policyErr != nil {
		return adapterResponse{OK: false, Error: policyErr}
	}
	// mpp-go's charge mode option is the credential type: push sends a hash
	// credential, pull a transaction credential.
	var credentialType tempo.CredentialType
	switch input.Mode {
	case "":
	case "push":
		credentialType = tempo.CredentialTypeHash
	case "pull":
		credentialType = tempo.CredentialTypeTransaction
	default:
		return adapterResponse{OK: false, Error: &adapterError{Type: "unsupported_operation", Message: fmt.Sprintf("Unsupported mode: %s", input.Mode)}}
	}
	method, err := tempoclient.New(tempoclient.Config{
		PrivateKey:     tempoClientPrivateKey,
		RPCURL:         input.RPCURL,
		CredentialType: credentialType,
		PaymentPolicy:  policy,
	})
	if err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "generation_error", Message: err.Error()}}
	}

	var calls atomic.Int64
	result := func(response adapterResponse) adapterResponse {
		response.Effects = &adapterEffects{Credentials: calls.Load()}
		return response
	}
	httpError := func(err error) adapterResponse {
		return result(adapterResponse{OK: false, Error: &adapterError{Type: "http_error", Message: err.Error()}})
	}

	var body io.Reader
	if input.Body != nil {
		body = strings.NewReader(*input.Body)
	}
	request, err := http.NewRequest(input.Method, input.URL, body)
	if err != nil {
		return httpError(err)
	}
	response, err := client.New([]client.Method{countingTempoMethod{Method: method, calls: &calls}}).Do(request)
	if err != nil {
		return httpError(err)
	}
	defer response.Body.Close()
	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return httpError(err)
	}
	return result(adapterResponse{OK: true, Value: map[string]any{
		"status":  response.StatusCode,
		"headers": responseHeaders(response.Header),
		"body":    string(responseBody),
	}})
}
