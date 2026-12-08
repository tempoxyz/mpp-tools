package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/tempoxyz/mpp-go/pkg/mpp"
	"github.com/tempoxyz/mpp-go/pkg/tempo"
	charge "github.com/tempoxyz/mpp-go/pkg/tempo/server"
	temposigner "github.com/tempoxyz/tempo-go/pkg/signer"
	tempotx "github.com/tempoxyz/tempo-go/pkg/transaction"
)

// tempoChargeValidateTransactionInput is a sponsored transaction credential
// to validate: the payer signs the transaction awaiting a fee payer, and the
// charge, configured with the fee payer, validates it for the request.
type tempoChargeValidateTransactionInput struct {
	PayerPrivateKey    string         `json:"payerPrivateKey"`
	FeePayerPrivateKey string         `json:"feePayerPrivateKey"`
	FeeToken           string         `json:"feeToken"`
	Challenge          map[string]any `json:"challenge"`
	Request            map[string]any `json:"request"`
	Transaction        struct {
		ChainID              json.RawMessage `json:"chainId"`
		MaxPriorityFeePerGas json.RawMessage `json:"maxPriorityFeePerGas"`
		MaxFeePerGas         json.RawMessage `json:"maxFeePerGas"`
		GasLimit             json.RawMessage `json:"gasLimit"`
		Calls                []struct {
			To    string          `json:"to"`
			Value json.RawMessage `json:"value"`
			Data  string          `json:"data"`
		} `json:"calls"`
		NonceKey    json.RawMessage `json:"nonceKey"`
		Nonce       json.RawMessage `json:"nonce"`
		ValidBefore json.RawMessage `json:"validBefore"`
	} `json:"transaction"`
}

// tempoTransactionUint resolves a vector's transaction integer: "max" is
// 2^256-1 and "now+N" is N seconds from now.
func tempoTransactionUint(raw json.RawMessage) (*big.Int, error) {
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		text = strings.TrimSpace(string(raw))
	}
	switch {
	case text == "max":
		return new(big.Int).Set(tempo.ExpiringNonceKey), nil
	case strings.HasPrefix(text, "now+"):
		seconds, ok := new(big.Int).SetString(strings.TrimPrefix(text, "now+"), 10)
		if !ok {
			return nil, fmt.Errorf("invalid transaction integer %q", text)
		}
		return seconds.Add(seconds, big.NewInt(time.Now().Unix())), nil
	}
	value, ok := new(big.Int).SetString(text, 0)
	if !ok {
		return nil, fmt.Errorf("invalid transaction integer %q", text)
	}
	return value, nil
}

func tempoTransactionUints(raws ...json.RawMessage) ([]*big.Int, error) {
	values := make([]*big.Int, len(raws))
	for index, raw := range raws {
		value, err := tempoTransactionUint(raw)
		if err != nil {
			return nil, err
		}
		values[index] = value
	}
	return values, nil
}

// runTempoChargeValidateTransaction validates a sponsored transaction
// credential with mpp-go's Tempo charge, as a server does before broadcasting
// it. Its RPC answers only eth_chainId; any other call is a broken setup.
func runTempoChargeValidateTransaction(raw json.RawMessage) adapterResponse {
	fail := func(err error) adapterResponse {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
	}
	var input tempoChargeValidateTransactionInput
	if err := json.Unmarshal(raw, &input); err != nil {
		return fail(err)
	}
	tx := input.Transaction
	values, err := tempoTransactionUints(tx.ChainID, tx.MaxFeePerGas, tx.MaxPriorityFeePerGas, tx.GasLimit, tx.NonceKey, tx.Nonce, tx.ValidBefore)
	if err != nil {
		return fail(err)
	}
	chainID, maxFee, maxPriorityFee, gasLimit, nonceKey, nonce, validBefore := values[0], values[1], values[2], values[3], values[4], values[5], values[6]
	builder := tempotx.NewBuilder(chainID).
		SetMaxFeePerGas(maxFee).
		SetMaxPriorityFeePerGas(maxPriorityFee).
		SetGas(gasLimit.Uint64()).
		SetNonceKey(nonceKey).
		SetNonce(nonce.Uint64()).
		SetValidBefore(validBefore.Uint64()).
		SetSponsored(true)
	for _, call := range tx.Calls {
		value, err := tempoTransactionUint(call.Value)
		if err != nil {
			return fail(err)
		}
		builder.AddCall(common.HexToAddress(call.To), value, common.FromHex(call.Data))
	}
	payer, err := temposigner.NewSigner(input.PayerPrivateKey)
	if err != nil {
		return fail(err)
	}
	signed := builder.Build()
	if err := tempotx.SignTransaction(signed, payer); err != nil {
		return fail(err)
	}
	serialized, err := tempotx.Serialize(signed, nil)
	if err != nil {
		return fail(err)
	}
	// The sponsored form mpp-go's client sends: the sender and fee payer marker follow the transaction.
	serialized += strings.TrimPrefix(strings.ToLower(payer.Address().Hex()), "0x") + "feefeefeefee"

	requestJSON, err := json.Marshal(input.Request)
	if err != nil {
		return fail(err)
	}
	challenge := mpp.ChallengeEcho{
		ID:      fmt.Sprint(input.Challenge["id"]),
		Realm:   fmt.Sprint(input.Challenge["realm"]),
		Method:  fmt.Sprint(input.Challenge["method"]),
		Intent:  fmt.Sprint(input.Challenge["intent"]),
		Request: base64.RawURLEncoding.EncodeToString(requestJSON),
	}
	if expires, ok := input.Challenge["expires"].(string); ok {
		challenge.Expires = expires
	}
	credential := &mpp.Credential{
		Challenge: challenge,
		Payload:   map[string]any{"type": "transaction", "signature": serialized},
	}

	var unexpected []string
	var unexpectedMu sync.Mutex
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var call struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&call)
		response := map[string]any{"jsonrpc": "2.0", "id": call.ID}
		if call.Method == "eth_chainId" {
			response["result"] = fmt.Sprintf("0x%x", chainID)
		} else {
			unexpectedMu.Lock()
			unexpected = append(unexpected, "unexpected method "+call.Method)
			unexpectedMu.Unlock()
			response["error"] = map[string]any{"code": -32601, "message": "unexpected method " + call.Method}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer rpc.Close()

	intent, err := charge.NewIntent(charge.IntentConfig{
		RPCURL:             rpc.URL,
		Store:              tempo.NewMemoryStore(),
		FeePayerPrivateKey: input.FeePayerPrivateKey,
		AllowedFeeTokens:   []string{input.FeeToken},
		FeeToken:           input.FeeToken,
	})
	if err != nil {
		return fail(err)
	}
	validation, err := intent.Validate(context.Background(), credential, input.Request)
	unexpectedMu.Lock()
	setupErrors := strings.Join(unexpected, "; ")
	unexpectedMu.Unlock()
	if setupErrors != "" {
		// A fake-RPC failure is not a payment rejection: keep it from passing rejection vectors.
		return fail(errors.New(setupErrors))
	}
	if err != nil {
		var paymentErr *mpp.PaymentError
		if !errors.As(err, &paymentErr) {
			return fail(err)
		}
		return adapterResponse{OK: false, Error: &adapterError{Type: "verification_error", Message: err.Error()}}
	}
	sender, _ := validation.Details["sender"].(string)
	return adapterResponse{OK: true, Value: map[string]any{
		"mode":  validation.Details["mode"],
		"payer": strings.ToLower(sender),
	}}
}
