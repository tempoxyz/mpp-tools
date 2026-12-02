package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/tempoxyz/mpp-go/pkg/mpp"
	"github.com/tempoxyz/mpp-go/pkg/tempo"
	tempoclient "github.com/tempoxyz/mpp-go/pkg/tempo/client"
)

// tempoClientPrivateKey is the fixed payer key tempo.charge.credential signs
// with (address 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266).
const tempoClientPrivateKey = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"

// proofSourceAddress matches the address that ends a did:pkh source.
var proofSourceAddress = regexp.MustCompile(`0x[0-9a-fA-F]{40}$`)

// runTempoChargeCredential asks mpp-go's client Tempo charge for the
// credential it sends for the challenge. The method's RPC answers only
// eth_chainId (with the challenge's chain ID) and every other call with an
// error; a credential that needed one is reported as unsupported_operation.
func runTempoChargeCredential(raw json.RawMessage) adapterResponse {
	var input struct {
		Challenge mpp.Challenge `json:"challenge"`
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
	}
	// The node answers eth_chainId with the challenge's methodDetails.chainId.
	var chain struct {
		Challenge struct {
			Request struct {
				MethodDetails struct {
					ChainID *uint64 `json:"chainId"`
				} `json:"methodDetails"`
			} `json:"request"`
		} `json:"challenge"`
	}
	_ = json.Unmarshal(raw, &chain)
	chainID := chain.Challenge.Request.MethodDetails.ChainID

	var firstCall string
	var callMu sync.Mutex
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var call struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&call)
		w.Header().Set("Content-Type", "application/json")
		if call.Method == "eth_chainId" && chainID != nil {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      call.ID,
				"result":  fmt.Sprintf("0x%x", *chainID),
			})
			return
		}
		callMu.Lock()
		if firstCall == "" {
			firstCall = call.Method
			if firstCall == "" {
				firstCall = "unknown method"
			}
		}
		callMu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      call.ID,
			"error":   map[string]any{"code": -32603, "message": "no node: " + call.Method},
		})
	}))
	defer rpc.Close()

	method, err := tempoclient.New(tempoclient.Config{PrivateKey: tempoClientPrivateKey, RPCURL: rpc.URL})
	if err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "generation_error", Message: err.Error()}}
	}
	credential, err := method.CreateCredential(context.Background(), &input.Challenge)
	if err != nil {
		callMu.Lock()
		call := firstCall
		callMu.Unlock()
		if call != "" {
			return adapterResponse{OK: false, Error: &adapterError{Type: "unsupported_operation", Message: fmt.Sprintf("client needed the chain (%s): %v", call, err)}}
		}
		return adapterResponse{OK: false, Error: &adapterError{Type: "generation_error", Message: err.Error()}}
	}

	payload := make(map[string]any, len(credential.Payload))
	for key, value := range credential.Payload {
		payload[key] = value
	}
	if signature, ok := payload["signature"].(string); ok {
		payload["signature"] = normalizeSignatureV(signature)
	}
	value := map[string]any{"payload": payload}
	if credential.Source != "" {
		value["source"] = proofSourceAddress.ReplaceAllStringFunc(credential.Source, strings.ToLower)
	}
	return adapterResponse{OK: true, Value: value}
}

// runTempoChargeCredentialNode asks mpp-go's client Tempo charge for the
// credential it sends for the challenge against the local Tempo node at
// rpcUrl; the runner decodes the transaction it signed or broadcast.
func runTempoChargeCredentialNode(raw json.RawMessage) adapterResponse {
	var input struct {
		Challenge mpp.Challenge `json:"challenge"`
		Policy    *struct {
			Currencies      []string `json:"currencies"`
			MaxAtomicAmount string   `json:"maxAtomicAmount"`
		} `json:"policy"`
		RPCURL string `json:"rpcUrl"`
	}
	if err := json.Unmarshal(raw, &input); err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
	}
	// mpp-go refuses nonzero payments without a policy: without one in the
	// input, allow every payment, as a client without spending limits does in
	// mppx. A policy maps to MaxAtomicAmount, which also pins the currency.
	policy := func(context.Context, tempo.ChargeRequest) error { return nil }
	if input.Policy != nil {
		if len(input.Policy.Currencies) != 1 || input.Policy.MaxAtomicAmount == "" {
			return adapterResponse{OK: false, Error: &adapterError{Type: "unsupported_operation", Message: "mpp-go's MaxAtomicAmount policy takes one currency and a limit"}}
		}
		limit, ok := new(big.Int).SetString(input.Policy.MaxAtomicAmount, 10)
		if !ok {
			return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: "invalid maxAtomicAmount"}}
		}
		policy = tempoclient.MaxAtomicAmount(input.Policy.Currencies[0], limit)
	}
	method, err := tempoclient.New(tempoclient.Config{
		PrivateKey:    tempoClientPrivateKey,
		RPCURL:        input.RPCURL,
		PaymentPolicy: policy,
	})
	if err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "generation_error", Message: err.Error()}}
	}
	credential, err := method.CreateCredential(context.Background(), &input.Challenge)
	if err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "generation_error", Message: err.Error()}}
	}
	payload := make(map[string]any, len(credential.Payload))
	for key, value := range credential.Payload {
		payload[key] = value
	}
	value := map[string]any{"payload": payload}
	if credential.Source != "" {
		value["source"] = proofSourceAddress.ReplaceAllStringFunc(credential.Source, strings.ToLower)
	}
	return adapterResponse{OK: true, Value: value}
}

// normalizeSignatureV writes a 65-byte signature's recovery byte as 27 or 28,
// so SDKs that encode it as 0 or 1 compare equal.
func normalizeSignatureV(signature string) string {
	if len(signature) != 132 || !strings.HasPrefix(signature, "0x") {
		return signature
	}
	v, err := strconv.ParseUint(signature[130:], 16, 8)
	if err != nil || v > 1 {
		return signature
	}
	return signature[:130] + fmt.Sprintf("%02x", v+27)
}
