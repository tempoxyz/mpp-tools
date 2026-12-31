package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/tempoxyz/mpp-go/pkg/mpp"
	"github.com/tempoxyz/mpp-go/pkg/server"
	stripecharge "github.com/tempoxyz/mpp-go/pkg/stripe/server"
	"github.com/tempoxyz/mpp-go/pkg/tempo"
)

const (
	// stripeConformanceSecretKey signs the Stripe operations' Challenge IDs.
	stripeConformanceSecretKey = "conformance-stripe-secret-32-bytes-min"
	// stripeConformanceRealm is the realm the Stripe operations' server uses.
	stripeConformanceRealm = "conformance.local"
	// stripeConformanceExpires is the expiry the Stripe operations issue.
	stripeConformanceExpires = "2099-01-29T12:05:30Z"
	// stripeConformanceAPIKey is the Stripe secret key sent to the stub.
	stripeConformanceAPIKey = "sk_test_conformance"
	// stripeReceiptTimestamp replaces the receipt time, which varies by run.
	stripeReceiptTimestamp = "2026-01-29T12:00:30Z"
)

// stripeCreate is one PaymentIntent create the Stripe stub received: its form
// parameters and its Idempotency-Key and Stripe-Account headers.
type stripeCreate struct {
	params         url.Values
	idempotencyKey string
	stripeAccount  string
}

// fakeStripe serves Stripe's POST /v1/payment_intents with the vector's
// paymentIntent fixture: its id and status, and the Idempotent-Replayed header
// when the fixture is replayed or a create repeats an earlier idempotency key,
// as Stripe does. A request for another path, or, when spt is set, with a
// shared_payment_granted_token other than it, is recorded as unexpected.
type fakeStripe struct {
	mu         sync.Mutex
	creates    []stripeCreate
	unexpected string
	server     *httptest.Server
}

func newFakeStripe(paymentIntent map[string]any, spt string) *fakeStripe {
	fake := &fakeStripe{}
	replayed, _ := paymentIntent["replayed"].(bool)
	fake.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if r.Method != http.MethodPost || r.URL.Path != "/v1/payment_intents" {
			fake.record(fmt.Sprintf("unexpected Stripe request %s %s", r.Method, r.URL.Path))
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		params, err := url.ParseQuery(string(body))
		if err != nil {
			fake.record("undecodable PaymentIntent form")
		}
		if spt != "" && params.Get("shared_payment_granted_token") != spt {
			fake.record("unexpected shared_payment_granted_token")
		}
		key := r.Header.Get("Idempotency-Key")
		repeated := false
		for _, create := range fake.creates {
			if key != "" && create.idempotencyKey == key {
				repeated = true
			}
		}
		fake.creates = append(fake.creates, stripeCreate{params: params, idempotencyKey: key, stripeAccount: r.Header.Get("Stripe-Account")})
		if repeated || replayed {
			w.Header().Set("Idempotent-Replayed", "true")
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": paymentIntent["id"], "status": paymentIntent["status"]})
	}))
	return fake
}

func (f *fakeStripe) record(call string) {
	if f.unexpected == "" {
		f.unexpected = call
	}
}

func (f *fakeStripe) unexpectedCall() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.unexpected
}

func (f *fakeStripe) recorded() []stripeCreate {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]stripeCreate(nil), f.creates...)
}

type stripeVectorInput struct {
	Concurrent    bool            `json:"concurrent"`
	Attempts      int             `json:"attempts"`
	Challenge     stripeChanges   `json:"challenge"`
	Connect       json.RawMessage `json:"connect"`
	IssuedRequest bool            `json:"issuedRequest"`
	PaymentIntent map[string]any  `json:"paymentIntent"`
	Payload       map[string]any  `json:"payload"`
	Request       map[string]any  `json:"request"`
}

// stripeChanges are the Challenge fields a vector changes before the
// credential answers it.
type stripeChanges struct {
	Expires string         `json:"expires"`
	ID      string         `json:"id"`
	Intent  string         `json:"intent"`
	Request map[string]any `json:"request"`
}

func stripeFailure(message string) adapterResponse {
	return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: message}}
}

// stripeMethodDetails reads the vector request's networkId (default
// "conformance"), paymentMethodTypes (default ["card"]) and metadata.
func stripeMethodDetails(request map[string]any) (string, []string, map[string]string) {
	details, _ := request["methodDetails"].(map[string]any)
	networkID, _ := details["networkId"].(string)
	if networkID == "" {
		networkID = "conformance"
	}
	types := []string{}
	if values, ok := details["paymentMethodTypes"].([]any); ok {
		for _, value := range values {
			if text, ok := value.(string); ok {
				types = append(types, text)
			}
		}
	} else {
		types = []string{"card"}
	}
	var metadata map[string]string
	if values, ok := details["metadata"].(map[string]any); ok {
		metadata = map[string]string{}
		for key, value := range values {
			metadata[key] = fmt.Sprint(value)
		}
	}
	return networkID, types, metadata
}

func stripeReceipt(receipt *mpp.Receipt) map[string]any {
	value := map[string]any{
		"status":    receipt.Status,
		"method":    receipt.Method,
		"timestamp": stripeReceiptTimestamp,
		"reference": receipt.Reference,
	}
	if receipt.ExternalID != "" {
		value["externalId"] = receipt.ExternalID
	}
	return value
}

// runStripeExternalIDBinding verifies a Stripe charge credential with
// mpp-go's server Stripe charge against the Stripe stub and reports whether
// the receipt keeps the server-bound externalId.
func runStripeExternalIDBinding(raw json.RawMessage) adapterResponse {
	var input stripeVectorInput
	if err := json.Unmarshal(raw, &input); err != nil {
		return stripeFailure(err.Error())
	}
	request := maps.Clone(input.Request)
	if request == nil {
		request = map[string]any{}
	}
	details, _ := request["methodDetails"].(map[string]any)
	details = maps.Clone(details)
	if details == nil {
		details = map[string]any{}
	}
	if _, ok := details["networkId"]; !ok {
		details["networkId"] = "conformance"
	}
	request["methodDetails"] = details
	networkID, types, _ := stripeMethodDetails(request)
	spt, _ := input.Payload["spt"].(string)

	fake := newFakeStripe(input.PaymentIntent, spt)
	defer fake.server.Close()
	method, err := stripecharge.New(stripecharge.Config{
		APIBase:            fake.server.URL,
		NetworkID:          networkID,
		PaymentMethodTypes: types,
		SecretKey:          stripeConformanceAPIKey,
		Store:              tempo.NewMemoryStore(),
	})
	if err != nil {
		return stripeFailure(err.Error())
	}
	challenge, err := mpp.NewChallengeWithError(stripeConformanceSecretKey, stripeConformanceRealm, "stripe", "charge", request, mpp.WithExpires(stripeConformanceExpires))
	if err != nil {
		return stripeFailure(err.Error())
	}
	payload := input.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	authorization, err := mpp.FormatCredential(challenge.NewCredential(payload))
	if err != nil {
		return stripeFailure(err.Error())
	}
	result, err := server.VerifyOrChallenge(context.Background(), server.VerifyParams{
		Authorization: authorization,
		Expires:       stripeConformanceExpires,
		Intent:        method.Intents()["charge"],
		Method:        "stripe",
		Realm:         stripeConformanceRealm,
		Request:       request,
		SecretKey:     stripeConformanceSecretKey,
	})
	// A request the stub could not serve means the setup is broken, so the
	// outcome, even a rejection, says nothing about the SDK.
	if call := fake.unexpectedCall(); call != "" {
		return stripeFailure("fake Stripe received " + call)
	}
	if err != nil {
		errorType := serverErrorType(err)
		if errorType != "invalid_challenge" {
			errorType = "verification_failed"
		}
		return adapterResponse{OK: true, Value: map[string]any{"ok": false, "errorType": errorType}}
	}
	if result == nil || result.Receipt == nil {
		return adapterResponse{OK: true, Value: map[string]any{"ok": false, "errorType": "verification_failed"}}
	}
	return adapterResponse{OK: true, Value: map[string]any{"ok": true, "receipt": stripeReceipt(result.Receipt)}}
}

// stripeReportedParams are the PaymentIntent create parameters
// stripe.charge.verify compares, as Stripe's form encoding sends them.
// Others, such as metadata, vary by SDK.
var stripeReportedParams = []string{
	"amount",
	"currency",
	"confirm",
	"shared_payment_granted_token",
	"application_fee_amount",
	"on_behalf_of",
	"transfer_group",
}

// normalizePaymentIntentCreate reports one create as the golden adapter's
// normalizePaymentIntentCreate does: the compared parameters, transfer_data,
// the Stripe-Account context and whether the idempotency key binds the
// Challenge ID and the SPT.
func normalizePaymentIntentCreate(create stripeCreate, challengeID, spt string) map[string]any {
	call := map[string]any{}
	for _, key := range stripeReportedParams {
		if values, ok := create.params[key]; ok && len(values) > 0 {
			call[key] = values[0]
		}
	}
	transfer := map[string]any{}
	for _, key := range []string{"destination", "amount"} {
		if values, ok := create.params["transfer_data["+key+"]"]; ok && len(values) > 0 {
			transfer[key] = values[0]
		}
	}
	if len(transfer) > 0 {
		call["transfer_data"] = transfer
	}
	if create.stripeAccount != "" {
		call["stripeAccount"] = create.stripeAccount
	}
	key := create.idempotencyKey
	call["idempotencyKey"] = map[string]any{
		"bindsChallengeId": key != "" && strings.Contains(key, challengeID),
		"bindsSpt":         key != "" && spt != "" && strings.Contains(key, spt),
	}
	return call
}

// runStripeChargeVerify verifies a Stripe charge credential through an
// mpp-go Stripe route: the server issues the route's Challenge with Charge,
// the credential answers it (or one re-signed with the vector's changed
// fields, or a tampered id), and Charge checks it against the route,
// attempts times on the same server and stub. The vector's connect is the
// route's Connect settlement, loaded from the mppx-shaped JSON
// ConnectSettlement unmarshals.
func runStripeChargeVerify(raw json.RawMessage) adapterResponse {
	var input stripeVectorInput
	if err := json.Unmarshal(raw, &input); err != nil {
		return stripeFailure(err.Error())
	}
	attempts := input.Attempts
	if attempts <= 0 {
		attempts = 1
	}
	var settlement *stripecharge.ConnectSettlement
	if len(input.Connect) > 0 && string(input.Connect) != "null" {
		settlement = &stripecharge.ConnectSettlement{}
		if err := json.Unmarshal(input.Connect, settlement); err != nil {
			if !isFractionalNumber(err) {
				return stripeFailure(err.Error())
			}
			// A fractional amount is not a ConnectSettlement mpp-go can hold,
			// so no route takes it: every attempt is refused before Stripe.
			results := make([]any, attempts)
			for i := range results {
				results[i] = map[string]any{"ok": false}
			}
			return adapterResponse{OK: true, Value: map[string]any{"results": results, "paymentIntents": []any{}}}
		}
	}
	request := input.Request
	networkID, types, metadata := stripeMethodDetails(request)
	amount, _ := request["amount"].(string)
	currency, _ := request["currency"].(string)
	description, _ := request["description"].(string)
	externalID, _ := request["externalId"].(string)
	spt, _ := input.Payload["spt"].(string)

	fake := newFakeStripe(input.PaymentIntent, "")
	defer fake.server.Close()
	method, err := stripecharge.New(stripecharge.Config{
		APIBase:            fake.server.URL,
		Connect:            settlement,
		Currency:           currency,
		Decimals:           0,
		Metadata:           metadata,
		NetworkID:          networkID,
		PaymentMethodTypes: types,
		SecretKey:          stripeConformanceAPIKey,
		Store:              tempo.NewMemoryStore(),
	})
	if err != nil {
		return stripeFailure(err.Error())
	}
	payments, err := server.New(method, stripeConformanceRealm, stripeConformanceSecretKey)
	if err != nil {
		return stripeFailure(err.Error())
	}
	// Decimals 0, so the route's amount is the request's base units as is.
	params := server.ChargeParams{
		Amount:      amount,
		Description: description,
		Expires:     stripeConformanceExpires,
		ExternalID:  externalID,
	}
	ctx := context.Background()
	issued, err := payments.Charge(ctx, params)
	if err != nil {
		return stripeFailure(err.Error())
	}
	if issued == nil || issued.Challenge == nil {
		return stripeFailure("the route issued no Challenge")
	}
	challenge := *issued.Challenge
	issuedRequest := challenge.Request
	changes := input.Challenge
	if changes.Intent != "" || changes.Expires != "" || changes.Request != nil {
		// Re-signed with the server's secret, keeping the other fields, so
		// only the changed field can make the SDK reject it.
		if changes.Intent != "" {
			challenge.Intent = changes.Intent
		}
		if changes.Expires != "" {
			challenge.Expires = changes.Expires
		}
		if changes.Request != nil {
			challenge.Request = changes.Request
			challenge.RequestB64 = ""
		}
		challenge.ID, err = mpp.GenerateChallengeIDWithError(mpp.GenerateChallengeIDInput{
			Digest:    challenge.Digest,
			Expires:   challenge.Expires,
			Header:    challenge.Header,
			Intent:    challenge.Intent,
			Method:    challenge.Method,
			Opaque:    challenge.Opaque,
			Realm:     challenge.Realm,
			Request:   challenge.Request,
			SecretKey: stripeConformanceSecretKey,
		})
		if err != nil {
			return stripeFailure(err.Error())
		}
	}
	if changes.ID != "" {
		challenge.ID = changes.ID
	}
	payload := input.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	authorization, err := mpp.FormatCredential(challenge.NewCredential(payload))
	if err != nil {
		return stripeFailure(err.Error())
	}

	params.Authorization = authorization
	present := func() map[string]any {
		attemptCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		result, err := payments.Charge(attemptCtx, params)
		if err != nil || result == nil || result.Receipt == nil {
			return map[string]any{"ok": false}
		}
		return map[string]any{"ok": true, "receipt": stripeReceipt(result.Receipt)}
	}
	results := []any{}
	if input.Concurrent {
		done := make(chan map[string]any, 2)
		go func() { done <- present() }()
		go func() { done <- present() }()
		first, second := <-done, <-done
		if second["ok"] == true {
			first, second = second, first
		}
		results = append(results, first, second)
	} else {
		for range attempts {
			results = append(results, present())
		}
	}
	if call := fake.unexpectedCall(); call != "" {
		return stripeFailure("fake Stripe received " + call)
	}

	// A repeated create with the same parameters and idempotency key is one
	// PaymentIntent to Stripe.
	seen := map[string]bool{}
	paymentIntents := []any{}
	for _, create := range fake.recorded() {
		call := normalizePaymentIntentCreate(create, challenge.ID, spt)
		key, _ := json.Marshal([]any{call, create.idempotencyKey})
		if !seen[string(key)] {
			seen[string(key)] = true
			paymentIntents = append(paymentIntents, call)
		}
	}
	output := map[string]any{"results": results, "paymentIntents": paymentIntents}
	if input.IssuedRequest {
		// The charge request the route's Challenge was issued with.
		output["issuedRequest"] = issuedRequest
	}
	return adapterResponse{OK: true, Value: output}
}

// isFractionalNumber reports whether err is json refusing a non-integer
// number for an integer field, the one decode error a route refuses rather
// than a malformed fixture.
func isFractionalNumber(err error) bool {
	var typeErr *json.UnmarshalTypeError
	if !errors.As(err, &typeErr) || !strings.HasPrefix(typeErr.Value, "number ") {
		return false
	}
	return strings.ContainsAny(strings.TrimPrefix(typeErr.Value, "number "), ".eE")
}
