package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	coderws "github.com/coder/websocket"
)

func TestNormalizeResponsesWebSocketPayload_ReplaysPreviousInputAndDropsPreviousResponseID(t *testing.T) {
	route := compiledRoute{
		BridgeWebsocketToHTTP: true,
	}
	applyBridgeRouteDefaults(&route, false, false)
	state := &responsesWSBridgeState{
		LastReplayInputExists: true,
		LastReplayInput: []json.RawMessage{
			json.RawMessage(`{"type":"message","role":"user","content":"hello"}`),
		},
	}

	prepared, err := normalizeResponsesWebSocketPayload([]byte(`{
		"type":"response.create",
		"model":"gpt-5.3-codex",
		"previous_response_id":"resp_1",
		"input":[{"type":"message","role":"user","content":"world"}]
	}`), route, state)
	if err != nil {
		t.Fatalf("normalizeResponsesWebSocketPayload: %v", err)
	}

	var body map[string]any
	if err := json.Unmarshal(prepared.Body, &body); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	if _, exists := body["previous_response_id"]; exists {
		t.Fatalf("previous_response_id should be removed for HTTP bridge")
	}
	input, ok := body["input"].([]any)
	if !ok {
		t.Fatalf("input should be an array")
	}
	if len(input) != 2 {
		t.Fatalf("input length = %d, want 2", len(input))
	}
}

func TestNormalizeResponsesWebSocketPayload_FunctionCallOutputAddsItemReference(t *testing.T) {
	route := compiledRoute{
		BridgeWebsocketToHTTP: true,
	}
	applyBridgeRouteDefaults(&route, false, false)
	state := &responsesWSBridgeState{}

	prepared, err := normalizeResponsesWebSocketPayload([]byte(`{
		"type":"response.create",
		"model":"gpt-5.3-codex",
		"previous_response_id":"resp_1",
		"input":[{"type":"function_call_output","call_id":"call_1","output":"ok"}]
	}`), route, state)
	if err != nil {
		t.Fatalf("normalizeResponsesWebSocketPayload: %v", err)
	}

	var body map[string]any
	if err := json.Unmarshal(prepared.Body, &body); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	input, ok := body["input"].([]any)
	if !ok {
		t.Fatalf("input should be an array")
	}
	if len(input) != 2 {
		t.Fatalf("input length = %d, want 2", len(input))
	}
	ref, ok := input[0].(map[string]any)
	if !ok {
		t.Fatalf("input[0] should be an object")
	}
	if ref["type"] != "item_reference" || ref["id"] != "call_1" {
		t.Fatalf("input[0] = %#v, want item_reference call_1", ref)
	}
}

func TestNormalizeResponsesWebSocketPayload_FunctionCallOutputAddsCachedToolCall(t *testing.T) {
	route := compiledRoute{
		BridgeWebsocketToHTTP: true,
	}
	applyBridgeRouteDefaults(&route, false, false)
	state := &responsesWSBridgeState{
		FunctionCallsByCallID: map[string]map[string]any{
			"call_1": {
				"type":    "function_call",
				"call_id": "call_1",
				"name":    "shell",
			},
		},
	}

	prepared, err := normalizeResponsesWebSocketPayload([]byte(`{
		"type":"response.create",
		"model":"gpt-5.3-codex",
		"previous_response_id":"resp_1",
		"input":[{"type":"function_call_output","call_id":"call_1","output":"ok"}]
	}`), route, state)
	if err != nil {
		t.Fatalf("normalizeResponsesWebSocketPayload: %v", err)
	}

	var body map[string]any
	if err := json.Unmarshal(prepared.Body, &body); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	input := body["input"].([]any)
	first := input[0].(map[string]any)
	second := input[1].(map[string]any)
	if first["type"] != "function_call" || first["call_id"] != "call_1" {
		t.Fatalf("input[0] = %#v, want cached function_call", first)
	}
	if second["type"] != "item_reference" || second["id"] != "call_1" {
		t.Fatalf("input[1] = %#v, want item_reference call_1", second)
	}
}

func TestNormalizeResponsesWebSocketPayload_PreviousResponseWithEmptyInputRequiresReplay(t *testing.T) {
	route := compiledRoute{
		BridgeWebsocketToHTTP: true,
	}
	applyBridgeRouteDefaults(&route, false, false)

	_, err := normalizeResponsesWebSocketPayload([]byte(`{
		"type":"response.create",
		"model":"gpt-5.3-codex",
		"previous_response_id":"resp_missing",
		"input":[]
	}`), route, &responsesWSBridgeState{})
	if err == nil {
		t.Fatalf("expected an error when continuation has empty input and no replay state")
	}
}

func TestNormalizeResponsesWebSocketPayload_ExplicitEmptyInputWithoutContinuationIsPreserved(t *testing.T) {
	route := compiledRoute{
		BridgeWebsocketToHTTP: true,
	}
	applyBridgeRouteDefaults(&route, false, false)

	prepared, err := normalizeResponsesWebSocketPayload([]byte(`{
		"type":"response.create",
		"model":"gpt-5.3-codex",
		"input":[]
	}`), route, &responsesWSBridgeState{})
	if err != nil {
		t.Fatalf("normalizeResponsesWebSocketPayload: %v", err)
	}

	if len(prepared.Body) != 0 {
		t.Fatalf("body should be empty for synthetic empty turn")
	}
	if len(prepared.SyntheticResponse) == 0 {
		t.Fatalf("synthetic response should be set")
	}
	var event map[string]any
	if err := json.Unmarshal(prepared.SyntheticResponse, &event); err != nil {
		t.Fatalf("unmarshal synthetic response: %v", err)
	}
	if event["type"] != "response.completed" {
		t.Fatalf("synthetic event type = %v, want response.completed", event["type"])
	}
}

func TestForwardResponsesWebSocketTurn_UpstreamErrorReturnsCapture(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"bad request"}}`))
	}))
	defer upstream.Close()

	target := mustParseURLForTest(t, upstream.URL)
	proxy := &ProxyServer{
		httpClient: upstream.Client(),
	}
	route := compiledRoute{
		Prefix: "/v1/responses",
		Target: target,
	}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/v1/responses", nil)

	capture, err := proxy.forwardResponsesWebSocketTurn(req.Context(), noopWSConn{}, req, route, []byte(`{"model":"gpt-5.3-codex"}`))
	if err != nil {
		t.Fatalf("forwardResponsesWebSocketTurn: %v", err)
	}
	if capture == nil {
		t.Fatalf("capture should not be nil on upstream error")
	}
}

func TestPickRoute_MatchesHostPattern(t *testing.T) {
	proxy := &ProxyServer{
		routes: []compiledRoute{
			{
				Hosts:  []string{"chatgpt.com"},
				Prefix: "/backend-api/codex/responses",
				Target: mustParseURLForTest(t, "https://axonhub.example.com"),
			},
		},
	}

	route := proxy.pickRoute("chatgpt.com", "/backend-api/codex/responses", false)
	if route.Target == nil || route.Target.Host != "axonhub.example.com" {
		t.Fatalf("route.Target = %#v, want axonhub.example.com", route.Target)
	}

	route = proxy.pickRoute("api.openai.com", "/backend-api/codex/responses", false)
	if route.Target != nil {
		t.Fatalf("route.Target = %#v, want nil", route.Target)
	}
}

func TestTargetURLFromForwardRequest_UsesAbsoluteFormTarget(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://api.openai.com/v1/models", nil)
	target, err := targetURLFromForwardRequest(req, false)
	if err != nil {
		t.Fatalf("targetURLFromForwardRequest: %v", err)
	}
	if target.String() != "http://api.openai.com" {
		t.Fatalf("target = %s, want http://api.openai.com", target.String())
	}
}

func TestCaptureResponsesEvent_CapturesTopLevelResponseIDAndFunctionCallItem(t *testing.T) {
	capture := newResponsesWSBridgeTurnCapture()

	captureResponsesEvent(capture, []byte(`{
		"type":"response.output_item.done",
		"response_id":"resp_123",
		"item":{
			"type":"function_call",
			"id":"fc_123",
			"call_id":"call_123",
			"name":"shell"
		}
	}`))

	if capture.ResponseID != "resp_123" {
		t.Fatalf("capture.ResponseID = %q, want resp_123", capture.ResponseID)
	}
	item := capture.FunctionCallsByCallID["call_123"]
	if item == nil {
		t.Fatalf("function call for call_123 should be captured")
	}
	if item["name"] != "shell" {
		t.Fatalf("captured item = %#v, want name shell", item)
	}
}

func TestExpandConfigPath_ExpandsTildeHome(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("os.UserHomeDir: %v", err)
	}

	got, err := expandConfigPath("~/.codexproxy-ca/cert.pem")
	if err != nil {
		t.Fatalf("expandConfigPath: %v", err)
	}

	want := filepath.Join(home, ".codexproxy-ca", "cert.pem")
	if got != want {
		t.Fatalf("path = %q, want %q", got, want)
	}
}

type noopWSConn struct{}

func (noopWSConn) Write(ctx context.Context, msgType coderws.MessageType, payload []byte) error {
	return nil
}

func mustParseURLForTest(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	return parsed
}
