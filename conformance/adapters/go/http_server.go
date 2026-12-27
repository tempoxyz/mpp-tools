package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/tempoxyz/mpp-go/pkg/mpp"
	"github.com/tempoxyz/mpp-go/pkg/server"
)

type httpServerOffer struct {
	Method  string            `json:"method"`
	Intent  string            `json:"intent"`
	Request map[string]string `json:"request"`
	Expires string            `json:"expires,omitempty"`
	// Description is the offer's human-readable description parameter.
	Description string            `json:"description,omitempty"`
	Meta        map[string]string `json:"meta,omitempty"`
}

type httpServerRoute struct {
	Path        string                `json:"path"`
	Offers      []httpServerOffer     `json:"offers"`
	EchoHeaders []string              `json:"echoHeaders,omitempty"`
	BearerAuth  *httpServerBearerAuth `json:"bearerAuth,omitempty"`
	// DeniedPaidRequests is how many paid requests the route's own policy
	// answers with 403 after the payment verified.
	DeniedPaidRequests int `json:"deniedPaidRequests,omitempty"`
	// GonePaidRequests is how many requests whose credential validates the
	// route answers with 404, without settling, because the resource is missing.
	GonePaidRequests int `json:"gonePaidRequests,omitempty"`
}

// httpServerBearerAuth is a route's other authentication: requests must carry
// Authorization: Bearer <token>, and DeniedToken authenticates but is not allowed.
type httpServerBearerAuth struct {
	Token       string  `json:"token"`
	DeniedToken *string `json:"deniedToken,omitempty"`
}

// bearerVerifier checks the route's bearer token as an mpp-go identity
// verifier, which runs before a challenge is issued or the Payment credential
// is read, as the golden adapter's verifier does with mppx.
func bearerVerifier(auth *httpServerBearerAuth) *server.IdentityVerifier {
	return &server.IdentityVerifier{
		ReadsAuthorization: true,
		Verify: func(r *http.Request) server.IdentityVerification {
			header := r.Header.Get("Authorization")
			if header == "" {
				return server.IdentityVerification{Status: server.IdentityMissing, Header: http.Header{"Www-Authenticate": {"Bearer"}}}
			}
			if auth.DeniedToken != nil && header == "Bearer "+*auth.DeniedToken {
				return server.IdentityVerification{Status: server.IdentityForbidden, Reason: "token not allowed"}
			}
			if header != "Bearer "+auth.Token {
				return server.IdentityVerification{
					Status: server.IdentityInvalid,
					Reason: "invalid token",
					Header: http.Header{"Www-Authenticate": {`Bearer error="invalid_token"`}},
				}
			}
			return server.IdentityVerification{Status: server.IdentityValid, Value: auth.Token}
		},
	}
}

// errUnsupported marks scenario features mpp-go's server cannot serve, so the
// pair runner skips the scenario instead of failing it.
type errUnsupported struct{ reason string }

func (e errUnsupported) Error() string { return e.reason }

type httpServerInput struct {
	Port      int    `json:"port"`
	Realm     string `json:"realm"`
	SecretKey string `json:"secretKey"`
	// PreviousSecretKeys are earlier challenge-binding secrets a restarted
	// server still accepts Challenges bound with.
	PreviousSecretKeys []string          `json:"previousSecretKeys,omitempty"`
	RequiresAuth       bool              `json:"requiresAuth"`
	Routes             []httpServerRoute `json:"routes"`
}

// countersPath is where the server reports its counters; route paths cannot
// contain a dot.
const countersPath = "/.counters"

// settledChallenges records the challenge ids the stand-in methods settled, so
// a replayed credential is rejected as mpp-go's own charge methods reject one,
// and counts the settlements, the paid resource responses, the route requests
// that carried a Payment credential and the 402s the routes sent for countersPath.
type settledChallenges struct {
	mu          sync.Mutex
	ids         map[string]bool
	settled     int
	handled     int
	credentials int
	challenged  int
}

// claim checks and records a challenge id under one lock, so of concurrent
// requests with one credential only the first settles.
func (s *settledChallenges) claim(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ids[id] {
		return false
	}
	s.ids[id] = true
	s.settled++
	return true
}

// used reports whether a challenge id was settled, without recording it.
func (s *settledChallenges) used(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ids[id]
}

// handle counts a paid resource response the routes produced.
func (s *settledChallenges) handle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handled++
}

// request counts a route request: whether it carried a Payment credential,
// and whether the route answered it with a 402.
func (s *settledChallenges) request(credential bool, status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if credential {
		s.credentials++
	}
	if status == http.StatusPaymentRequired {
		s.challenged++
	}
}

// counters returns the running totals the server reports at countersPath.
func (s *settledChallenges) counters() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return map[string]int{
		"handled":     s.handled,
		"settled":     s.settled,
		"credentials": s.credentials,
		"challenged":  s.challenged,
	}
}

// statusRecorder remembers the status a handler wrote.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

// conformanceServerMethod is the stand-in charge method every http.server offer
// uses: its payload is { type: "transaction", signature }, it declines the
// signature 0xdecline, settles each challenge once and returns a fixed receipt.
// Its Validate only reads the settled state, so Mpp.ValidateCredential checks a
// credential without settling it; Broadcast settles.
type conformanceServerMethod struct {
	name    string
	settled *settledChallenges
}

func (m conformanceServerMethod) Name() string { return m.name }

// The server also offers authorize to exercise clients that do not implement it.
func (m conformanceServerMethod) Intents() map[string]server.Intent {
	return map[string]server.Intent{
		"authorize": conformanceChargeIntent{name: m.name, intent: "authorize", settled: m.settled},
		"charge":    conformanceChargeIntent{name: m.name, intent: "charge", settled: m.settled},
		"session":   conformanceChargeIntent{name: m.name, intent: "session", settled: m.settled},
	}
}

// conformanceChargeIntent is one intent of the stand-in method.
type conformanceChargeIntent struct {
	name    string
	intent  string
	settled *settledChallenges
}

func (i conformanceChargeIntent) Name() string { return i.intent }

var _ server.BroadcastingIntent = conformanceChargeIntent{}

// check runs the non-mutating checks: the payload shape, the declined
// signature and whether the challenge was already settled.
func (i conformanceChargeIntent) check(credential *mpp.Credential) (string, error) {
	payloadType, _ := credential.Payload["type"].(string)
	signature, ok := credential.Payload["signature"].(string)
	if payloadType != "transaction" || !ok {
		return "", mpp.ErrInvalidPayload("payload must be { type: \"transaction\", signature: string }")
	}
	if signature == "0xdecline" {
		return "", mpp.ErrVerificationFailed("payment declined")
	}
	if i.settled.used(credential.Challenge.ID) {
		return "", mpp.ErrCredentialReplayed("credential already used")
	}
	return signature, nil
}

// Validate checks a credential without settling it.
func (i conformanceChargeIntent) Validate(_ context.Context, credential *mpp.Credential, request map[string]any) (*server.Validation, error) {
	if _, err := i.check(credential); err != nil {
		return nil, err
	}
	return &server.Validation{
		Challenge:  credential.Challenge,
		Credential: credential,
		Intent:     i.intent,
		Method:     i.name,
		Request:    request,
	}, nil
}

// Verify settles a credential; it is the same as Broadcast.
func (i conformanceChargeIntent) Verify(ctx context.Context, credential *mpp.Credential, request map[string]any) (*mpp.Receipt, error) {
	return i.Broadcast(ctx, credential, request)
}

// Broadcast checks a credential again and settles its challenge once.
func (i conformanceChargeIntent) Broadcast(_ context.Context, credential *mpp.Credential, _ map[string]any) (*mpp.Receipt, error) {
	signature, err := i.check(credential)
	if err != nil {
		return nil, err
	}
	if !i.settled.claim(credential.Challenge.ID) {
		return nil, mpp.ErrCredentialReplayed("credential already used")
	}
	return &mpp.Receipt{
		Status:    "success",
		Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Reference: "ref-" + signature,
		Method:    i.name,
	}, nil
}

// newHTTPServerHandler builds the payment-protected routes of an http.server
// scenario with mpp-go's server engine: ChargeMiddleware for one offer,
// ComposeMiddleware for several.
func newHTTPServerHandler(input httpServerInput) (http.Handler, error) {
	settled := &settledChallenges{ids: map[string]bool{}}
	payments := map[string]*server.Mpp{}
	for _, route := range input.Routes {
		for _, offer := range route.Offers {
			if _, ok := payments[offer.Method]; ok {
				continue
			}
			payment, err := server.New(
				conformanceServerMethod{name: offer.Method, settled: settled},
				input.Realm,
				input.SecretKey,
				server.WithRequiresAuth(input.RequiresAuth),
				server.WithPreviousSecretKeys(input.PreviousSecretKeys...),
			)
			if err != nil {
				return nil, err
			}
			payments[offer.Method] = payment
		}
	}

	mux := http.NewServeMux()
	routes := map[string]http.Handler{}
	for _, route := range input.Routes {
		route := route
		if len(route.Offers) == 0 {
			return nil, fmt.Errorf("route %s has no offers", route.Path)
		}
		var identity []*server.IdentityVerifier
		if route.BearerAuth != nil {
			identity = []*server.IdentityVerifier{bearerVerifier(route.BearerAuth)}
		}
		offers := make([]server.Offer, 0, len(route.Offers))
		for _, offer := range route.Offers {
			if offer.Intent != "" && offer.Intent != "charge" && offer.Intent != "session" && offer.Intent != "authorize" {
				return nil, errUnsupported{fmt.Sprintf("unsupported intent %q", offer.Intent)}
			}
			offers = append(offers, server.Offer{
				Mpp: payments[offer.Method],
				Params: server.ChargeParams{
					Intent:      offer.Intent,
					Identity:    identity,
					Amount:      offer.Request["amount"],
					Currency:    offer.Request["currency"],
					Recipient:   offer.Request["recipient"],
					Expires:     offer.Expires,
					Description: offer.Description,
					Meta:        offer.Meta,
				},
			})
		}
		denied := 0
		var deniedMu sync.Mutex
		gone := 0
		var goneMu sync.Mutex
		routePayments := make([]*server.Mpp, 0, len(offers))
		for _, offer := range offers {
			routePayments = append(routePayments, offer.Mpp)
		}
		paid := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The resource's own policy denies the first paid requests after the
			// payment verified: a 403 with no challenge and no receipt.
			deniedMu.Lock()
			deny := denied < route.DeniedPaidRequests
			if deny {
				denied++
			}
			deniedMu.Unlock()
			if deny {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"type":   "about:blank",
					"title":  "Forbidden",
					"status": http.StatusForbidden,
					"detail": "payment verified; access denied by policy",
				})
				return
			}
			settled.handle()
			body := map[string]any{"ok": true, "path": route.Path}
			for _, name := range route.EchoHeaders {
				if values := r.Header.Values(name); len(values) > 0 {
					body[name] = values[0]
				} else {
					body[name] = nil
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(body)
		})
		var protect func(http.Handler) http.Handler
		if len(offers) == 1 {
			protect = server.ChargeMiddleware(offers[0].Mpp, offers[0].Params)
		} else {
			protect = server.ComposeMiddleware(offers...)
		}
		protected := protect(paid)
		if route.GonePaidRequests <= 0 {
			routes[route.Path] = protected
			continue
		}
		routes[route.Path] = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The resource is missing after the payment verified: mpp-go validates
			// the credential without settling it, and the route answers 404 with no
			// challenge, so the same credential pays once the resource is back.
			goneMu.Lock()
			if gone < route.GonePaidRequests && credentialValidates(r, routePayments) {
				gone++
				goneMu.Unlock()
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"type":   "about:blank",
					"title":  "Not Found",
					"status": http.StatusNotFound,
					"detail": "resource not found",
				})
				return
			}
			goneMu.Unlock()
			protected.ServeHTTP(w, r)
		})
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == countersPath {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(settled.counters())
			return
		}
		handler, ok := routes[r.URL.Path]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		header := "Authorization"
		if input.RequiresAuth {
			header = "Payment-Authorization"
		}
		value := r.Header.Get(header)
		credential := len(value) > len("Payment ") && strings.EqualFold(value[:len("Payment ")], "Payment ")
		recorder := &statusRecorder{ResponseWriter: w}
		handler.ServeHTTP(recorder, r)
		settled.request(credential, recorder.status)
	})
	return mux, nil
}

// credentialValidates reports whether the request's Payment credential passes
// mpp-go's Mpp.ValidateCredential for one of the route's offers: the challenge
// id's HMAC binding, realm, method, intent, expiry and the method's
// non-mutating Validate, without settling. ValidateCredential never sees the
// request, so the body digest the challenge binds is compared here, as the
// payment middleware does; a mismatch falls through to its 402.
func credentialValidates(r *http.Request, payments []*server.Mpp) bool {
	for _, payment := range payments {
		header := r.Header.Get(payment.CredentialHeader())
		value, err := mpp.FindPaymentAuthorizationStrict(header)
		if err != nil || value == "" {
			continue
		}
		credential, err := mpp.ParseCredential(value)
		if err != nil {
			continue
		}
		if _, err := payment.ValidateCredential(r.Context(), credential); err == nil && matchesBodyDigest(r, credential) {
			return true
		}
	}
	return false
}

// matchesBodyDigest reports whether the request body matches the digest the
// credential's challenge binds: true when it binds none. It restores r.Body
// for the handler that runs next.
func matchesBodyDigest(r *http.Request, credential *mpp.Credential) bool {
	if credential.Challenge.Digest == "" {
		return true
	}
	body, err := server.ReadRequestBody(r)
	return err == nil && mpp.VerifyBodyDigest(credential.Challenge.Digest, body)
}

// handleHTTPServer starts the http.server operation: it writes the adapter
// response with the server URL, then serves until the process is terminated.
func handleHTTPServer(raw json.RawMessage) {
	var input httpServerInput
	if err := json.Unmarshal(raw, &input); err != nil {
		printJSON(adapterResponse{OK: false, Error: &adapterError{Type: "http_error", Message: err.Error()}})
		return
	}
	handler, err := newHTTPServerHandler(input)
	if err != nil {
		errorType := "http_error"
		if _, ok := err.(errUnsupported); ok {
			errorType = "unsupported_operation"
		}
		printJSON(adapterResponse{OK: false, Error: &adapterError{Type: errorType, Message: err.Error()}})
		return
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", input.Port))
	if err != nil {
		printJSON(adapterResponse{OK: false, Error: &adapterError{Type: "http_error", Message: err.Error()}})
		return
	}
	url := "http://" + listener.Addr().String()
	printJSON(adapterResponse{OK: true, Value: map[string]any{"url": url, "countersUrl": url + countersPath}})
	_ = http.Serve(listener, handler)
}
