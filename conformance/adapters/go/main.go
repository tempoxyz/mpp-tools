package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ethereum/go-ethereum/common"
	"github.com/tempoxyz/mpp-go/pkg/client"
	"github.com/tempoxyz/mpp-go/pkg/mpp"
	"github.com/tempoxyz/mpp-go/pkg/server"
	"github.com/tempoxyz/mpp-go/pkg/tempo"
	charge "github.com/tempoxyz/mpp-go/pkg/tempo/server"
)

type commandResponse struct {
	Success   bool   `json:"success"`
	Result    any    `json:"result,omitempty"`
	Error     string `json:"error,omitempty"`
	ErrorType string `json:"error_type,omitempty"`
}

type adapterRequest struct {
	Schema int             `json:"schema"`
	Op     string          `json:"op"`
	Input  json.RawMessage `json:"input"`
}

type adapterResponse struct {
	CredentialCalls *int            `json:"credentialCalls,omitempty"`
	OK              bool            `json:"ok"`
	Value           any             `json:"value,omitempty"`
	Error           *adapterError   `json:"error,omitempty"`
	Effects         *adapterEffects `json:"effects,omitempty"`
}

const minimumSecretKeyBytes = 32

type adapterError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

type serverVerifyInput struct {
	Realm             string         `json:"realm"`
	SecretKey         string         `json:"secretKey"`
	Method            string         `json:"method"`
	Intent            string         `json:"intent"`
	Request           map[string]any `json:"request"`
	Expires           string         `json:"expires,omitempty"`
	VerificationError string         `json:"verificationError,omitempty"`
	Credential        credentialDTO  `json:"credential"`
}

type credentialDTO struct {
	Challenge mpp.Challenge   `json:"challenge"`
	Payload   map[string]any  `json:"payload"`
	Source    json.RawMessage `json:"source,omitempty"`
}

type httpPayment struct {
	Payload map[string]any  `json:"payload"`
	Source  json.RawMessage `json:"source"`
}

type httpPaymentRequest struct {
	ObserveCredentialCalls bool              `json:"observeCredentialCalls,omitempty"`
	URL                    string            `json:"url"`
	Method                 string            `json:"method"`
	Headers                map[string]string `json:"headers"`
	Body                   *string           `json:"body"`
	Payment                httpPayment       `json:"payment"`
	Mode                   string            `json:"mode"`
	// Policy is what the paying client accepts, checked before it creates a
	// Credential.
	Policy *httpPaymentPolicy `json:"policy,omitempty"`
}

// httpPaymentPolicy is a pay step's client spending policy.
type httpPaymentPolicy struct {
	MaxAmount          string   `json:"maxAmount,omitempty"`
	Currencies         []string `json:"currencies,omitempty"`
	Recipients         []string `json:"recipients,omitempty"`
	MaxValiditySeconds *int64   `json:"maxValiditySeconds,omitempty"`
}

// spendingOptions maps a client policy onto mpp-go's spending options, as the
// TypeScript golden adapter maps it onto mppx's: WithMaxPayment per allowed
// currency (a payment in any other asset is refused) and a WithAuthorize hook
// for the rest. Both read only the Challenge's request and expiry, never its
// description.
func spendingOptions(policy *httpPaymentPolicy, method string) ([]client.Option, error) {
	if policy == nil {
		return nil, nil
	}
	var maxAmount *big.Int
	if policy.MaxAmount != "" {
		amount, ok := new(big.Int).SetString(policy.MaxAmount, 10)
		if !ok {
			return nil, fmt.Errorf("invalid policy maxAmount: %q", policy.MaxAmount)
		}
		maxAmount = amount
	}
	var options []client.Option
	if maxAmount != nil && policy.Currencies != nil {
		limits := make([]client.AssetLimit, 0, len(policy.Currencies))
		for _, currency := range policy.Currencies {
			limits = append(limits, client.AssetLimit{Network: method, Asset: currency, Amount: maxAmount})
		}
		options = append(options, client.WithMaxPayment(limits...))
	}
	options = append(options, client.WithAuthorize(func(_ context.Context, requirement client.Requirement, challenge *mpp.Challenge) error {
		if maxAmount != nil && requirement.Amount.Cmp(maxAmount) > 0 {
			return errors.New("amount over the limit")
		}
		if policy.Currencies != nil && !slices.Contains(policy.Currencies, requirement.Asset) {
			return errors.New("currency not allowed")
		}
		if policy.Recipients != nil && (requirement.Recipient == "" || !slices.Contains(policy.Recipients, requirement.Recipient)) {
			return errors.New("recipient not allowed")
		}
		if policy.MaxValiditySeconds != nil {
			// A Challenge without an expiry has an unbounded validity window.
			if challenge.Expires == "" {
				return errors.New("validity window too long")
			}
			expires, err := time.Parse(time.RFC3339, challenge.Expires)
			if err != nil || time.Until(expires) > time.Duration(*policy.MaxValiditySeconds)*time.Second {
				return errors.New("validity window too long")
			}
		}
		return nil
	}))
	return options, nil
}

type conformancePaymentMethod struct {
	calls   *int
	payload map[string]any
	source  string
}

func (m conformancePaymentMethod) Name() string {
	return "tempo"
}

func (m conformancePaymentMethod) Intent() string {
	return "charge"
}

func (m conformancePaymentMethod) CreateCredential(_ context.Context, challenge *mpp.Challenge) (*mpp.Credential, error) {
	if m.calls != nil {
		(*m.calls)++
	}
	return &mpp.Credential{
		Challenge: challenge.ToEcho(),
		Payload:   m.payload,
		Source:    m.source,
	}, nil
}

type conformanceIntent struct {
	name         string
	method       string
	errorMessage string
}

func (i conformanceIntent) Name() string {
	return i.name
}

func (i conformanceIntent) Verify(_ context.Context, _ *mpp.Credential, _ map[string]any) (*mpp.Receipt, error) {
	if i.errorMessage != "" {
		// A method rejection is a PaymentError; plain errors are internal
		// failures (500 internal-payment-error), as in mppx.
		return nil, mpp.ErrVerificationFailed(i.errorMessage)
	}
	return &mpp.Receipt{
		Status:    "success",
		Timestamp: time.Date(2026, 1, 29, 12, 0, 0, 0, time.UTC),
		Reference: "conformance-receipt",
		Method:    i.method,
	}, nil
}

func main() {
	if len(os.Args) < 2 {
		handleAdapterRequest()
		return
	}

	command := os.Args[1]
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		printJSON(commandResponse{Success: false, Error: fmt.Sprintf("Failed to read stdin: %v", err), ErrorType: "unknown_error"})
		return
	}

	trimmed := strings.TrimSpace(string(input))
	switch command {
	case "parse-www-authenticate":
		handleParseWWWAuthenticate(trimmed)
	case "parse-authorization":
		handleParseAuthorization(trimmed)
	case "parse-receipt":
		handleParseReceipt(trimmed)
	case "format-www-authenticate":
		handleFormatWWWAuthenticate(trimmed)
	case "format-authorization":
		handleFormatAuthorization(trimmed)
	case "format-receipt":
		handleFormatReceipt(trimmed)
	case "base64url-encode":
		printJSON(commandResponse{Success: true, Result: base64.RawURLEncoding.EncodeToString([]byte(trimmed))})
	case "base64url-decode":
		handleBase64URLDecode(trimmed)
	case "generate-challenge-id":
		handleGenerateChallengeID(trimmed)
	default:
		printJSON(commandResponse{Success: false, Error: fmt.Sprintf("Unknown command: %s", command), ErrorType: "unknown_error"})
	}
}

func handleParseWWWAuthenticate(input string) {
	challenge, err := mpp.ParseChallenge(input)
	if err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "parse_error"})
		return
	}
	result := toMap(challenge)
	if challenge.Opaque != nil {
		// mpp-go decodes opaque into a map; the conformance ABI returns its
		// wire string, which a client must echo unchanged in the Credential.
		opaque, err := wireOpaque(challenge)
		if err != nil {
			printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "parse_error"})
			return
		}
		result["opaque"] = opaque
	}
	printJSON(commandResponse{Success: true, Result: result})
}

// wireOpaque returns the challenge's opaque auth-param as mpp-go puts it on
// the wire: the issuer's encoding while it still decodes to the parsed map.
// It formats a copy whose other free-text auth-params are placeholders, so a
// value FormatChallenge refuses to write (an id above U+00FF) does not fail a
// parse that mpp-go accepted. The copy keeps the issuer's opaque encoding.
func wireOpaque(challenge *mpp.Challenge) (string, error) {
	only := *challenge
	only.ID, only.Realm, only.Intent = "x", "", "x"
	only.Description, only.Digest, only.Expires, only.Header = "", "", "", ""
	header, err := mpp.FormatChallenge(&only)
	if err != nil {
		return "", err
	}
	opaque, ok := authParam(header, "opaque")
	if !ok {
		return "", fmt.Errorf("formatted challenge has no opaque parameter")
	}
	return opaque, nil
}

// authParam returns the value of the named auth-param in a formatted
// challenge. It scans parameter by parameter, skipping quoted strings and
// their backslash escapes, so text inside another parameter's value (such as
// a realm ending in ` opaque=`) never matches.
func authParam(header, name string) (string, bool) {
	rest := strings.TrimPrefix(strings.TrimLeft(header, " "), "Payment")
	for {
		rest = strings.TrimLeft(rest, " \t,")
		if rest == "" {
			return "", false
		}
		eq := strings.IndexByte(rest, '=')
		if eq < 0 {
			return "", false
		}
		key := strings.TrimSpace(rest[:eq])
		rest = strings.TrimLeft(rest[eq+1:], " \t")
		var value string
		if strings.HasPrefix(rest, "\"") {
			var b strings.Builder
			i := 1
			for ; i < len(rest) && rest[i] != '"'; i++ {
				if rest[i] == '\\' && i+1 < len(rest) {
					i++
				}
				b.WriteByte(rest[i])
			}
			if i >= len(rest) {
				return "", false
			}
			value, rest = b.String(), rest[i+1:]
		} else {
			end := strings.IndexAny(rest, " \t,")
			if end < 0 {
				end = len(rest)
			}
			value, rest = rest[:end], rest[end:]
		}
		if strings.EqualFold(key, name) {
			return value, true
		}
	}
}

func handleParseAuthorization(input string) {
	credential, err := mpp.ParseCredential(input)
	if err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "parse_error"})
		return
	}
	result := toMap(credential)
	if credential.Challenge.Opaque != nil {
		// As for challenge.parse: mpp-go decodes the echoed opaque into a map,
		// and the conformance ABI returns its wire string.
		opaque, err := wireCredentialOpaque(credential)
		if err != nil {
			printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "parse_error"})
			return
		}
		if challenge, ok := result["challenge"].(map[string]any); ok {
			challenge["opaque"] = opaque
		}
	}
	printJSON(commandResponse{Success: true, Result: result})
}

// wireCredentialOpaque returns the echoed challenge's opaque value as mpp-go
// puts it on the wire when it formats the Credential.
func wireCredentialOpaque(credential *mpp.Credential) (string, error) {
	header, err := mpp.FormatCredential(credential)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(strings.TrimPrefix(header, "Payment"))
	decoded, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return "", fmt.Errorf("formatted credential is not base64url: %w", err)
	}
	var wire struct {
		Challenge struct {
			Opaque string `json:"opaque"`
		} `json:"challenge"`
	}
	if err := json.Unmarshal(decoded, &wire); err != nil {
		return "", fmt.Errorf("formatted credential has no string opaque: %w", err)
	}
	if wire.Challenge.Opaque == "" {
		return "", fmt.Errorf("formatted credential has no opaque")
	}
	return wire.Challenge.Opaque, nil
}

func handleParseReceipt(input string) {
	receipt, err := parseConformanceReceipt(input)
	if err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "parse_error"})
		return
	}
	printJSON(commandResponse{Success: true, Result: receiptToMap(receipt)})
}

func handleFormatWWWAuthenticate(input string) {
	var challenge mpp.Challenge
	if err := json.Unmarshal([]byte(input), &challenge); err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "format_error"})
		return
	}
	if challenge.ID == "" {
		printJSON(commandResponse{Success: false, Error: "id must not be empty", ErrorType: "format_error"})
		return
	}

	header, err := mpp.FormatChallenge(&challenge)
	if err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "format_error"})
		return
	}
	printJSON(commandResponse{Success: true, Result: header})
}

func handleFormatAuthorization(input string) {
	var credential mpp.Credential
	if err := json.Unmarshal([]byte(input), &credential); err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "format_error"})
		return
	}

	header, err := mpp.FormatCredential(&credential)
	if err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "format_error"})
		return
	}
	printJSON(commandResponse{Success: true, Result: header})
}

func handleFormatReceipt(input string) {
	// UseNumber keeps method-defined integers beyond 2^53 exact on re-encode.
	var data map[string]any
	decoder := json.NewDecoder(strings.NewReader(input))
	decoder.UseNumber()
	if err := decoder.Decode(&data); err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "format_error"})
		return
	}

	timestamp, err := time.Parse(time.RFC3339, stringField(data, "timestamp"))
	if err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "format_error"})
		return
	}

	receipt := &mpp.Receipt{
		Status:         stringField(data, "status"),
		Timestamp:      timestamp.UTC(),
		Reference:      stringField(data, "reference"),
		Method:         stringField(data, "method"),
		ExternalID:     stringField(data, "externalId"),
		SubscriptionID: stringField(data, "subscriptionId"),
	}
	for key, value := range data {
		if _, reserved := receiptBaseFields[key]; reserved {
			continue
		}
		if receipt.Extensions == nil {
			receipt.Extensions = make(map[string]any)
		}
		receipt.Extensions[key] = value
	}
	if extra, ok := data["extra"].(map[string]any); ok {
		setReceiptExtra(receipt, extra)
	}

	formatted, err := mpp.FormatReceiptWithError(receipt)
	if err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "format_error"})
		return
	}

	printJSON(commandResponse{Success: true, Result: formatted})
}

func handleBase64URLDecode(input string) {
	// base64.RawURLEncoding skips embedded CR and LF, so reject every byte
	// outside the base64url alphabet first, as mpp.B64Decode does.
	if i := strings.IndexFunc(input, func(r rune) bool {
		return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	}); i >= 0 {
		printJSON(commandResponse{Success: false, Error: base64.CorruptInputError(i).Error(), ErrorType: "encoding_error"})
		return
	}
	decoded, err := base64.RawURLEncoding.DecodeString(input)
	if err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "encoding_error"})
		return
	}
	// The decode ABI returns a UTF-8 JSON string; bytes that cannot be
	// decoded must be an encoding_error, not U+FFFD replacements.
	if !utf8.Valid(decoded) {
		printJSON(commandResponse{Success: false, Error: "decoded value is not valid UTF-8", ErrorType: "encoding_error"})
		return
	}
	printJSON(commandResponse{Success: true, Result: string(decoded)})
}

func handleGenerateChallengeID(input string) {
	var data map[string]any
	if err := json.Unmarshal([]byte(input), &data); err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "generation_error"})
		return
	}

	result, err := generateConformanceChallengeID(
		stringField(data, "secretKey"),
		stringField(data, "realm"),
		stringField(data, "method"),
		stringField(data, "intent"),
		mapField(data, "request"),
		stringField(data, "expires"),
		stringField(data, "digest"),
		stringField(data, "header"),
		stringField(data, "opaque"),
	)
	if err != nil {
		printJSON(commandResponse{Success: false, Error: err.Error(), ErrorType: "generation_error"})
		return
	}
	printJSON(commandResponse{Success: true, Result: result})
}

func handleAdapterRequest() {
	input, err := io.ReadAll(os.Stdin)
	if err != nil {
		printJSON(adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}})
		return
	}

	var request adapterRequest
	if err := json.Unmarshal(input, &request); err != nil {
		printJSON(adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}})
		return
	}

	if request.Op == "mcp.credential.format" {
		// As in the MCP client, the SDK Credential marshals itself into metadata.
		var credential mpp.Credential
		if err := json.Unmarshal(request.Input, &credential); err != nil {
			printJSON(adapterResponse{Error: &adapterError{Type: "format_error", Message: "Cannot encode MCP Credential"}})
			return
		}
		printJSON(adapterResponse{OK: true, Value: map[string]any{mpp.MCPCredentialMetaKey: credential}})
		return
	}
	if request.Op == "server.verify" {
		handleServerVerify(request.Input)
		return
	}
	if request.Op == "http.payment_request" {
		handleHTTPPaymentRequest(request.Input)
		return
	}
	if request.Op == "http.server" {
		handleHTTPServer(request.Input)
		return
	}
	if request.Op == "tempo.receipt.verify" {
		printJSON(runTempoReceiptVerify(request.Input))
		return
	}
	if request.Op == "tempo.receipt.verify_sequence" {
		printJSON(runTempoReceiptVerifySequence(request.Input))
		return
	}
	if request.Op == "tempo.proof.verify" {
		printJSON(runTempoProofVerify(request.Input))
		return
	}
	if request.Op == "tempo.proof.typed_data" {
		printJSON(runTempoProofTypedData(request.Input))
		return
	}
	if request.Op == "stripe.external_id_binding" {
		printJSON(runStripeExternalIDBinding(request.Input))
		return
	}
	if request.Op == "stripe.charge.verify" {
		printJSON(runStripeChargeVerify(request.Input))
		return
	}
	if request.Op == "tempo.charge.credential" {
		printJSON(runTempoChargeCredential(request.Input))
		return
	}
	if request.Op == "tempo.charge.validate_transaction" {
		printJSON(runTempoChargeValidateTransaction(request.Input))
		return
	}
	if request.Op == "tempo.charge.credential_node" {
		printJSON(runTempoChargeCredentialNode(request.Input))
		return
	}
	if request.Op == "tempo.charge.race_node" {
		printJSON(runTempoChargeRaceNode(request.Input))
		return
	}
	if request.Op == "tempo.charge.http_node" {
		printJSON(runTempoChargeHTTPNode(request.Input))
		return
	}

	command, ok := legacyCommandForOperation(request.Op)
	if !ok {
		printJSON(adapterResponse{OK: false, Error: &adapterError{Type: "unsupported_operation", Message: fmt.Sprintf("Unknown operation: %s", request.Op)}})
		return
	}
	legacyInput, err := legacyInputForOperation(request.Op, request.Input)
	if err != nil {
		printJSON(adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}})
		return
	}
	result := runLegacyCommand(command, legacyInput, nil)
	printAdapterFromLegacy(request.Op, result)
}

type tempoProofInput struct {
	Account     string `json:"account"`
	ChainID     int64  `json:"chainId"`
	ChallengeID string `json:"challengeId"`
	Realm       string `json:"realm"`
}

func runTempoProofTypedData(raw json.RawMessage) adapterResponse {
	var input tempoProofInput
	if err := json.Unmarshal(raw, &input); err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
	}
	if !common.IsHexAddress(input.Account) {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: fmt.Sprintf("invalid account: %q", input.Account)}}
	}
	typed := tempo.ProofTypedData(input.ChainID, common.HexToAddress(input.Account), input.ChallengeID, input.Realm)
	return adapterResponse{OK: true, Value: map[string]any{
		"domain": map[string]any{
			"name":    typed.Domain.Name,
			"version": typed.Domain.Version,
			"chainId": (*big.Int)(typed.Domain.ChainId),
		},
		"types":       map[string]any{typed.PrimaryType: typed.Types[typed.PrimaryType]},
		"primaryType": typed.PrimaryType,
		"message":     typed.Message,
	}}
}

func handleHTTPPaymentRequest(raw json.RawMessage) {
	printJSON(runHTTPPaymentRequest(raw))
}

func runHTTPPaymentRequest(raw json.RawMessage) (result adapterResponse) {
	var input httpPaymentRequest
	if err := json.Unmarshal(raw, &input); err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "http_error", Message: err.Error()}}
	}

	var calls int
	if input.ObserveCredentialCalls {
		defer func() { result.CredentialCalls = &calls }()
	}
	var methods []client.Method
	switch input.Mode {
	case "plain":
	case "payment", "invalid_payload":
		methods = []client.Method{conformancePaymentMethod{
			calls:   &calls,
			payload: input.Payment.Payload,
			source:  stringSource(input.Payment.Source),
		}}
	default:
		return adapterResponse{OK: false, Error: &adapterError{
			Type:    "unsupported_operation",
			Message: fmt.Sprintf("Unsupported http.payment_request mode: %s", input.Mode),
		}}
	}

	var body io.Reader
	if input.Body != nil {
		body = strings.NewReader(*input.Body)
	}
	request, err := http.NewRequest(input.Method, input.URL, body)
	if err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "http_error", Message: err.Error()}}
	}
	for name, value := range input.Headers {
		request.Header.Set(name, value)
	}

	var response *http.Response
	if input.Mode == "plain" {
		response, err = http.DefaultClient.Do(request)
	} else {
		options, policyErr := spendingOptions(input.Policy, "tempo")
		if policyErr != nil {
			return adapterResponse{OK: false, Error: &adapterError{Type: "http_error", Message: policyErr.Error()}}
		}
		response, err = client.New(methods, options...).Do(request)
	}
	if err != nil {
		message := err.Error()
		if strings.Contains(message, "refusing cross-origin redirect") {
			message = "Refusing to send payment credential across redirect"
		}
		return adapterResponse{OK: false, Error: &adapterError{Type: "http_error", Message: message}}
	}
	defer response.Body.Close()

	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "http_error", Message: err.Error()}}
	}
	return adapterResponse{OK: true, Value: map[string]any{
		"status":  response.StatusCode,
		"headers": responseHeaders(response.Header),
		"body":    string(responseBody),
	}}
}

func stringSource(raw json.RawMessage) string {
	var source string
	_ = json.Unmarshal(raw, &source)
	return source
}

func responseHeaders(header http.Header) map[string]string {
	result := make(map[string]string, len(header))
	for name, values := range header {
		result[name] = strings.Join(values, ", ")
	}
	return result
}

func legacyCommandForOperation(op string) (string, bool) {
	commands := map[string]string{
		"challenge.parse":   "parse-www-authenticate",
		"challenge.format":  "format-www-authenticate",
		"credential.parse":  "parse-authorization",
		"credential.format": "format-authorization",
		"receipt.parse":     "parse-receipt",
		"receipt.format":    "format-receipt",
		"base64url.encode":  "base64url-encode",
		"base64url.decode":  "base64url-decode",
		"challenge.id":      "generate-challenge-id",
	}
	command, ok := commands[op]
	return command, ok
}

func legacyInputForOperation(op string, raw json.RawMessage) (string, error) {
	if strings.HasSuffix(op, ".parse") {
		var input struct {
			Header string `json:"header"`
		}
		if err := json.Unmarshal(raw, &input); err != nil {
			return "", err
		}
		return input.Header, nil
	}
	if strings.HasPrefix(op, "base64url.") {
		var input struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(raw, &input); err != nil {
			return "", err
		}
		return input.Text, nil
	}
	return string(raw), nil
}

func runLegacyCommand(command string, input string, env map[string]string) commandResponse {
	executable, err := os.Executable()
	if err != nil {
		return commandResponse{Success: false, Error: err.Error(), ErrorType: "unknown_error"}
	}
	cmd := exec.Command(executable, command)
	cmd.Stdin = strings.NewReader(input)
	cmd.Env = os.Environ()
	for key, value := range env {
		cmd.Env = append(cmd.Env, key+"="+value)
	}
	output, err := cmd.Output()
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			return commandResponse{Success: false, Error: string(exit.Stderr), ErrorType: "unknown_error"}
		}
		return commandResponse{Success: false, Error: err.Error(), ErrorType: "unknown_error"}
	}
	var generic map[string]any
	if err := json.Unmarshal(output, &generic); err != nil {
		return commandResponse{Success: false, Error: err.Error(), ErrorType: "unknown_error"}
	}
	if _, ok := generic["success"]; !ok {
		return commandResponse{Success: true, Result: generic}
	}
	encoded, _ := json.Marshal(generic)
	var result commandResponse
	if err := json.Unmarshal(encoded, &result); err != nil {
		return commandResponse{Success: false, Error: err.Error(), ErrorType: "unknown_error"}
	}
	return result
}

func handleServerVerify(raw json.RawMessage) {
	var input serverVerifyInput
	if err := json.Unmarshal(raw, &input); err != nil {
		printJSON(adapterResponse{OK: false, Error: &adapterError{Type: "verification_error", Message: err.Error()}})
		return
	}

	credential, err := input.Credential.toCredential()
	if err != nil {
		printJSON(adapterResponse{OK: false, Error: &adapterError{Type: "verification_error", Message: err.Error()}})
		return
	}

	authorization, err := mpp.FormatCredential(credential)
	if err != nil {
		printJSON(adapterResponse{OK: false, Error: &adapterError{Type: "verification_error", Message: err.Error()}})
		return
	}

	result, err := server.VerifyOrChallenge(context.Background(), server.VerifyParams{
		Authorization: authorization,
		Intent: conformanceIntent{
			name:         input.Intent,
			method:       input.Method,
			errorMessage: input.VerificationError,
		},
		Request:   input.Request,
		Realm:     input.Realm,
		SecretKey: input.SecretKey,
		Method:    input.Method,
		Expires:   input.Expires,
	})
	if err != nil {
		printJSON(adapterResponse{OK: true, Value: map[string]any{
			"ok":        false,
			"errorType": serverErrorType(err),
		}})
		return
	}
	if result == nil || result.Receipt == nil {
		printJSON(adapterResponse{OK: true, Value: map[string]any{
			"ok":        false,
			"errorType": "unknown_error",
		}})
		return
	}
	printJSON(adapterResponse{OK: true, Value: map[string]any{
		"ok":      true,
		"receipt": receiptToMap(result.Receipt),
	}})
}

func (c credentialDTO) toCredential() (*mpp.Credential, error) {
	payload := c.Payload
	if payload == nil {
		payload = map[string]any{}
	}
	source := ""
	if len(c.Source) > 0 && string(c.Source) != "null" {
		if err := json.Unmarshal(c.Source, &source); err != nil {
			return nil, fmt.Errorf("unsupported credential source shape")
		}
	}
	return &mpp.Credential{
		Challenge: c.Challenge.ToEcho(),
		Payload:   payload,
		Source:    source,
	}, nil
}

func serverErrorType(err error) string {
	paymentErr, ok := err.(*mpp.PaymentError)
	if !ok {
		return "unknown_error"
	}
	switch paymentErr.Type {
	case mpp.ErrorTypeMalformedCredential:
		return "malformed_credential"
	case mpp.ErrorTypeInvalidChallenge:
		return "invalid_challenge"
	case mpp.ErrorTypePaymentExpired:
		return "payment_expired"
	case mpp.ErrorTypeVerificationFailed:
		return "verification_failed"
	default:
		return "unknown_error"
	}
}

func printAdapterFromLegacy(op string, result commandResponse) {
	if !result.Success {
		printJSON(adapterResponse{OK: false, Error: &adapterError{Type: result.ErrorType, Message: result.Error}})
		return
	}
	printJSON(adapterResponse{OK: true, Value: adapterValueForOperation(op, result.Result)})
}

func adapterValueForOperation(op string, result any) any {
	if strings.HasSuffix(op, ".format") {
		return map[string]any{"header": result}
	}
	if strings.HasPrefix(op, "base64url.") {
		return map[string]any{"text": result}
	}
	if op == "challenge.id" {
		return map[string]any{"id": result}
	}
	return result
}

// toMap marshals a value with its custom MarshalJSON and returns a generic map.
func toMap(v any) map[string]any {
	b, err := json.Marshal(v)
	if err != nil {
		return map[string]any{}
	}
	var m map[string]any
	json.Unmarshal(b, &m)
	return m
}

func receiptToMap(receipt *mpp.Receipt) map[string]any {
	result := map[string]any{
		"status":    receipt.Status,
		"timestamp": formatReceiptTimestamp(receipt.Timestamp),
		"reference": receipt.Reference,
	}
	if receipt.Method != "" {
		result["method"] = receipt.Method
	}
	if receipt.ExternalID != "" {
		result["externalId"] = receipt.ExternalID
	}
	if receipt.SubscriptionID != "" {
		result["subscriptionId"] = receipt.SubscriptionID
	}
	if extra := receiptExtra(receipt); len(extra) > 0 {
		result["extra"] = extra
	}
	addReceiptExtensions(result, receipt.Extensions)
	return result
}

// receiptBaseFields are the top-level receipt keys with named mpp.Receipt
// fields; any other key is a method-defined extension (mpp.Receipt.Extensions).
var receiptBaseFields = map[string]struct{}{
	"status":         {},
	"timestamp":      {},
	"reference":      {},
	"method":         {},
	"externalId":     {},
	"subscriptionId": {},
	"extra":          {},
}

// receiptExtra returns the nested "extra" object the adapter keeps in
// Extensions["extra"]. The SDK's deprecated Receipt.Extra field is not used;
// "extra" stays reserved, so addReceiptExtensions never writes it.
func receiptExtra(receipt *mpp.Receipt) map[string]any {
	extra, _ := receipt.Extensions["extra"].(map[string]any)
	return extra
}

func setReceiptExtra(receipt *mpp.Receipt, extra map[string]any) {
	if receipt.Extensions == nil {
		receipt.Extensions = make(map[string]any)
	}
	receipt.Extensions["extra"] = extra
}

// addReceiptExtensions writes method-defined fields at the top level, as on
// the wire. Base fields always win.
func addReceiptExtensions(target map[string]any, extensions map[string]any) {
	for key, value := range extensions {
		if _, reserved := receiptBaseFields[key]; !reserved {
			target[key] = value
		}
	}
}

// parseConformanceReceipt is stricter than mpp.ParseReceipt: it requires
// method and timestamp fields that the library treats as optional.
func parseConformanceReceipt(header string) (*mpp.Receipt, error) {
	decoded, err := mpp.B64Decode(strings.TrimSpace(header))
	if err != nil {
		return nil, fmt.Errorf("mpp: invalid receipt encoding: %w", err)
	}

	status := stringField(decoded, "status")
	if status == "" {
		return nil, fmt.Errorf("mpp: receipt missing status")
	}
	if status != "success" {
		return nil, fmt.Errorf("mpp: invalid receipt status: %q", status)
	}

	method := stringField(decoded, "method")
	if method == "" {
		return nil, fmt.Errorf("mpp: receipt missing method")
	}

	timestampRaw := stringField(decoded, "timestamp")
	if timestampRaw == "" {
		return nil, fmt.Errorf("mpp: receipt missing timestamp")
	}
	timestamp, err := time.Parse(time.RFC3339Nano, timestampRaw)
	if err != nil {
		return nil, fmt.Errorf("mpp: invalid receipt timestamp: %w", err)
	}

	reference := stringField(decoded, "reference")
	if reference == "" {
		return nil, fmt.Errorf("mpp: receipt missing reference")
	}

	// The SDK parser keeps subscriptionId and method-defined top-level fields.
	parsed, err := mpp.ParseReceipt(header)
	if err != nil {
		return nil, err
	}

	receipt := &mpp.Receipt{
		Status:         status,
		Method:         method,
		Timestamp:      timestamp.UTC(),
		Reference:      reference,
		ExternalID:     stringField(decoded, "externalId"),
		SubscriptionID: parsed.SubscriptionID,
		Extensions:     parsed.Extensions,
	}
	if extra, ok := decoded["extra"].(map[string]any); ok {
		setReceiptExtra(receipt, extra)
	}

	return receipt, nil
}

// generateConformanceChallengeID computes the challenge ID with the SDK's
// mpp.GenerateChallengeIDWithError. opaque arrives as its wire form: base64url of a
// JSON string map.
func generateConformanceChallengeID(secretKey, realm, method, intent string, request map[string]any, expires, digest, header, opaque string) (string, error) {
	if len([]byte(secretKey)) < minimumSecretKeyBytes {
		return "", fmt.Errorf("secretKey must be at least %d bytes", minimumSecretKeyBytes)
	}

	var opaqueMap map[string]string
	if opaque != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(opaque)
		if err != nil {
			return "", fmt.Errorf("opaque must be base64url: %w", err)
		}
		if err := json.Unmarshal(decoded, &opaqueMap); err != nil {
			return "", fmt.Errorf("opaque must encode a JSON string map: %w", err)
		}
		if opaqueMap == nil {
			// JSON null decodes without error but would silently drop the
			// opaque binding, colliding with an absent opaque.
			return "", fmt.Errorf("opaque must encode a JSON string map, not null")
		}
	}

	return mpp.GenerateChallengeIDWithError(mpp.GenerateChallengeIDInput{
		SecretKey: secretKey,
		Realm:     realm,
		Method:    method,
		Intent:    intent,
		Request:   request,
		Expires:   expires,
		Digest:    digest,
		Opaque:    opaqueMap,
		Header:    header,
	})
}

func formatReceiptTimestamp(timestamp time.Time) string {
	return timestamp.UTC().Format(time.RFC3339Nano)
}

func stringField(data map[string]any, key string) string {
	value, ok := data[key]
	if !ok || value == nil {
		return ""
	}
	if text, ok := value.(string); ok {
		return text
	}
	return fmt.Sprint(value)
}

func mapField(data map[string]any, key string) map[string]any {
	value, ok := data[key]
	if !ok || value == nil {
		return map[string]any{}
	}
	if mapped, ok := value.(map[string]any); ok {
		return mapped
	}
	return map[string]any{}
}

func printJSON(value any) {
	encoded, err := json.Marshal(value)
	if err != nil {
		fmt.Fprintf(os.Stdout, `{"success":false,"error":%q,"error_type":"unknown_error"}`+"\n", err.Error())
		return
	}
	fmt.Fprintln(os.Stdout, string(encoded))
}

type tempoReceiptVerifyInput struct {
	Credential credentialDTO  `json:"credential"`
	Receipt    map[string]any `json:"receipt"`
}

// runTempoReceiptVerify verifies a hash credential against a receipt fixture
// served by an in-process JSON-RPC endpoint.
func runTempoReceiptVerify(raw json.RawMessage) adapterResponse {
	var input tempoReceiptVerifyInput
	if err := json.Unmarshal(raw, &input); err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
	}
	return verifyTempoReceipt(input, tempo.NewMemoryStore())
}

type tempoReceiptVerifySequenceInput struct {
	Steps []tempoReceiptVerifyInput `json:"steps"`
}

// runTempoReceiptVerifySequence verifies hash credentials in order with one
// store, as one server keeps one accepted-transfer record across requests. A
// rejection is a step result; any other failure fails the whole run.
func runTempoReceiptVerifySequence(raw json.RawMessage) adapterResponse {
	var input tempoReceiptVerifySequenceInput
	if err := json.Unmarshal(raw, &input); err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
	}
	store := tempo.NewMemoryStore()
	results := make([]map[string]any, 0, len(input.Steps))
	for _, step := range input.Steps {
		response := verifyTempoReceipt(step, store)
		switch {
		case response.OK:
			results = append(results, map[string]any{"ok": true, "value": response.Value})
		case response.Error != nil && response.Error.Type == "verification_error":
			results = append(results, map[string]any{"ok": false, "errorType": "verification_error"})
		default:
			return response
		}
	}
	return adapterResponse{OK: true, Value: map[string]any{"results": results}}
}

// verifyTempoReceipt verifies one hash credential against its receipt fixture
// with store as the charge's replay store.
func verifyTempoReceipt(input tempoReceiptVerifyInput, store tempo.Store) adapterResponse {
	credential, err := input.Credential.toCredential()
	if err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
	}
	request := input.Credential.Challenge.Request

	wantHash, _ := input.Receipt["transactionHash"].(string)
	var unexpected []string
	var unexpectedMu sync.Mutex
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var call struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params []any           `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
			unexpectedMu.Lock()
			unexpected = append(unexpected, "undecodable request: "+err.Error())
			unexpectedMu.Unlock()
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		response := map[string]any{"jsonrpc": "2.0", "id": call.ID}
		switch call.Method {
		case "eth_chainId":
			response["result"] = "0x1079"
		case "eth_getTransactionByHash":
			// Optional lookup in newer SDKs; the fixture carries no transaction body.
			response["result"] = nil
		case "eth_getTransactionReceipt":
			// A node only returns the receipt of the requested transaction.
			if len(call.Params) > 0 && strings.EqualFold(fmt.Sprint(call.Params[0]), wantHash) {
				response["result"] = input.Receipt
			} else {
				response["error"] = map[string]any{"code": -32000, "message": "receipt not found for transaction hash"}
			}
		default:
			unexpectedMu.Lock()
			unexpected = append(unexpected, "unexpected method "+call.Method)
			unexpectedMu.Unlock()
			response["error"] = map[string]any{"code": -32601, "message": "unexpected method " + call.Method}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	defer rpc.Close()

	intent, err := charge.NewIntent(charge.IntentConfig{RPCURL: rpc.URL, Store: store})
	if err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
	}
	receipt, err := intent.Verify(context.Background(), credential, request)
	unexpectedMu.Lock()
	setupErrors := strings.Join(unexpected, "; ")
	unexpectedMu.Unlock()
	if setupErrors != "" {
		// A fake-RPC failure is not a payment rejection: keep it from passing rejection vectors.
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: setupErrors}}
	}
	if err != nil {
		var paymentErr *mpp.PaymentError
		if !errors.As(err, &paymentErr) {
			return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
		}
		return adapterResponse{OK: false, Error: &adapterError{Type: "verification_error", Message: err.Error()}}
	}
	return adapterResponse{OK: true, Value: map[string]any{"status": receipt.Status, "reference": receipt.Reference}}
}

type tempoAccessKeyFixture struct {
	Account   string `json:"account"`
	AccessKey string `json:"accessKey"`
	Expiry    uint64 `json:"expiry"`
	Revoked   bool   `json:"revoked"`
}

type tempoProofVerifyInput struct {
	Credential credentialDTO           `json:"credential"`
	AccessKeys []tempoAccessKeyFixture `json:"accessKeys"`
}

// accountKeychainGetKeySelector is AccountKeychain.getKey(address account, address keyId).
const accountKeychainGetKeySelector = "0xbc298553"

// runTempoProofVerify verifies a zero-amount proof credential against an
// in-process JSON-RPC endpoint that answers AccountKeychain.getKey from the
// vector's access keys; an unknown key reads as the zero key.
func runTempoProofVerify(raw json.RawMessage) adapterResponse {
	var input tempoProofVerifyInput
	if err := json.Unmarshal(raw, &input); err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
	}
	credential, err := input.Credential.toCredential()
	if err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
	}
	request := input.Credential.Challenge.Request

	var unexpected []string
	var unexpectedMu sync.Mutex
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var call struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params []any           `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&call); err != nil {
			unexpectedMu.Lock()
			unexpected = append(unexpected, "undecodable request: "+err.Error())
			unexpectedMu.Unlock()
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		response := map[string]any{"jsonrpc": "2.0", "id": call.ID}
		result, ok := "", false
		switch call.Method {
		case "eth_chainId":
			result, ok = "0x1079", true
		case "eth_call":
			result, ok = answerProofCall(call.Params, input.AccessKeys)
		}
		if ok {
			response["result"] = result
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

	intent, err := charge.NewIntent(charge.IntentConfig{RPCURL: rpc.URL, Store: tempo.NewMemoryStore()})
	if err != nil {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
	}
	receipt, err := intent.Verify(context.Background(), credential, request)
	unexpectedMu.Lock()
	setupErrors := strings.Join(unexpected, "; ")
	unexpectedMu.Unlock()
	if setupErrors != "" {
		return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: setupErrors}}
	}
	if err != nil {
		var paymentErr *mpp.PaymentError
		if !errors.As(err, &paymentErr) {
			return adapterResponse{OK: false, Error: &adapterError{Type: "unknown_error", Message: err.Error()}}
		}
		return adapterResponse{OK: false, Error: &adapterError{Type: "verification_error", Message: err.Error()}}
	}
	return adapterResponse{OK: true, Value: map[string]any{"status": receipt.Status, "reference": receipt.Reference}}
}

// answerProofCall serves the account state used by proof verification.
func answerProofCall(params []any, keys []tempoAccessKeyFixture) (string, bool) {
	if len(params) == 0 {
		return "", false
	}
	tx, _ := params[0].(map[string]any)
	to, _ := tx["to"].(string)
	data, _ := tx["data"].(string)
	if data == "" {
		data, _ = tx["input"].(string)
	}
	data = strings.ToLower(data)
	// getConfigCommitment(address): proof fixtures use unconfigured accounts.
	if strings.EqualFold(to, "0xaacc000000000000000000000000000000000000") &&
		len(data) == 74 && strings.HasPrefix(data, "0x5bd93359"+strings.Repeat("0", 24)) && common.IsHexAddress(data[34:]) {
		return common.Hash{}.Hex(), true
	}
	if !strings.EqualFold(to, "0xaAAAaaAA00000000000000000000000000000000") ||
		!strings.HasPrefix(data, accountKeychainGetKeySelector) ||
		len(data) != len(accountKeychainGetKeySelector)+128 {
		return "", false
	}
	body := data[len(accountKeychainGetKeySelector):]
	account, keyID := common.HexToAddress(body[24:64]), common.HexToAddress(body[88:128])
	words := make([]*big.Int, 5)
	for index := range words {
		words[index] = new(big.Int)
	}
	for _, key := range keys {
		if common.HexToAddress(key.Account) == account && common.HexToAddress(key.AccessKey) == keyID {
			words[1].SetBytes(keyID.Bytes())
			words[2].SetUint64(key.Expiry)
			if key.Revoked {
				words[4].SetInt64(1)
			}
			break
		}
	}
	var result strings.Builder
	result.WriteString("0x")
	for _, word := range words {
		result.WriteString(fmt.Sprintf("%064x", word))
	}
	return result.String(), true
}
