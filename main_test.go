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
	"time"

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
	if second["type"] != "function_call_output" || second["call_id"] != "call_1" {
		t.Fatalf("input[1] = %#v, want function_call_output call_1", second)
	}
}

func TestNormalizeResponsesWebSocketPayload_FunctionCallOutputKeepsInlineToolCallWithoutItemReference(t *testing.T) {
	route := compiledRoute{
		BridgeWebsocketToHTTP: true,
	}
	applyBridgeRouteDefaults(&route, false, false)

	prepared, err := normalizeResponsesWebSocketPayload([]byte(`{
		"type":"response.create",
		"model":"gpt-5.5",
		"store":false,
		"input":[
			{"type":"function_call","call_id":"call_1","name":"shell","arguments":"{}","status":"completed"},
			{"type":"function_call_output","call_id":"call_1","output":"ok"}
		]
	}`), route, &responsesWSBridgeState{})
	if err != nil {
		t.Fatalf("normalizeResponsesWebSocketPayload: %v", err)
	}

	var body map[string]any
	if err := json.Unmarshal(prepared.Body, &body); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	input := body["input"].([]any)
	if len(input) != 2 {
		t.Fatalf("input length = %d, want 2", len(input))
	}
	for i, item := range input {
		itemMap, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("input[%d] should be object", i)
		}
		if itemMap["type"] == "item_reference" {
			t.Fatalf("input[%d] = %#v, did not want item_reference when function_call is inline", i, itemMap)
		}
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

func TestNormalizeResponsesWebSocketPayload_RejectsMessageIDPreviousResponseID(t *testing.T) {
	route := compiledRoute{
		BridgeWebsocketToHTTP: true,
	}
	applyBridgeRouteDefaults(&route, false, false)

	_, err := normalizeResponsesWebSocketPayload([]byte(`{
		"type":"response.create",
		"model":"gpt-5.3-codex",
		"previous_response_id":"msg_123",
		"input":[{"type":"message","role":"user","content":"hello"}]
	}`), route, &responsesWSBridgeState{})
	if err == nil {
		t.Fatalf("expected previous_response_id message id to be rejected")
	}
}

func TestParseResponsesWebSocketClientMessage_ResponseCancelDoesNotRequireModel(t *testing.T) {
	msg, err := parseResponsesWebSocketClientMessage([]byte(`{"type":"response.cancel","response_id":"resp_123"}`), compiledRoute{}, &responsesWSBridgeState{})
	if err != nil {
		t.Fatalf("parseResponsesWebSocketClientMessage: %v", err)
	}
	if msg.EventType != "response.cancel" {
		t.Fatalf("event type = %q, want response.cancel", msg.EventType)
	}
	if msg.CancelResponseID != "resp_123" {
		t.Fatalf("cancel response id = %q, want resp_123", msg.CancelResponseID)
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

func TestBuildWebSocketBridgeHTTPRequest_PreservesResponsesSubpathAndAddsBetaHeader(t *testing.T) {
	proxy := &ProxyServer{
		forwardAll: true,
	}
	route := compiledRoute{
		Prefix:          "/backend-api/codex/responses",
		RewritePrefixTo: "/v1/responses",
		Target:          mustParseURLForTest(t, "https://example.com"),
	}
	req := httptest.NewRequest(http.MethodGet, "http://chatgpt.com/backend-api/codex/responses/compact", nil)

	upstreamReq, err := proxy.buildWebSocketBridgeHTTPRequest(context.Background(), req, route, []byte(`{"model":"gpt-5.3-codex"}`))
	if err != nil {
		t.Fatalf("buildWebSocketBridgeHTTPRequest: %v", err)
	}
	if upstreamReq.URL.Path != "/v1/responses/compact" {
		t.Fatalf("path = %q, want /v1/responses/compact", upstreamReq.URL.Path)
	}
	if got := upstreamReq.Header.Get("OpenAI-Beta"); got != "responses=experimental" {
		t.Fatalf("OpenAI-Beta = %q, want responses=experimental", got)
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

func TestCaptureResponsesEvent_CapturesTerminalResponseIDFromTopLevelID(t *testing.T) {
	capture := newResponsesWSBridgeTurnCapture()

	captureResponsesEvent(capture, []byte(`{
		"type":"response.failed",
		"id":"resp_failed_1",
		"error":{"message":"boom"}
	}`))

	if capture.ResponseID != "resp_failed_1" {
		t.Fatalf("capture.ResponseID = %q, want resp_failed_1", capture.ResponseID)
	}
	if capture.TerminalEventType != "response.failed" {
		t.Fatalf("capture.TerminalEventType = %q, want response.failed", capture.TerminalEventType)
	}
}

func TestResponsesWebSocketBridge_CancelCancelsUpstreamTurn(t *testing.T) {
	upstreamCanceled := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Fatalf("method = %s, want POST", r.Method)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			t.Fatalf("response writer does not implement Flusher")
		}
		_, _ = w.Write([]byte("data: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_cancel_1\",\"model\":\"gpt-5.3-codex\"}}\n\n"))
		flusher.Flush()
		<-r.Context().Done()
		select {
		case upstreamCanceled <- struct{}{}:
		default:
		}
	}))
	defer upstream.Close()

	route := compiledRoute{
		Prefix:                "/v1/responses",
		Target:                mustParseURLForTest(t, upstream.URL),
		AllowWebsocket:        true,
		BridgeWebsocketToHTTP: true,
	}
	applyBridgeRouteDefaults(&route, false, false)
	proxy := &ProxyServer{
		httpClient: upstream.Client(),
		forwardAll: true,
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxy.serveWithRoute(w, r, route)
	}))
	defer server.Close()

	wsURL, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("parse ws url: %v", err)
	}
	wsURL.Scheme = "ws"
	wsURL.Path = "/v1/responses"

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, _, err := coderws.Dial(ctx, wsURL.String(), nil)
	if err != nil {
		t.Fatalf("coderws.Dial: %v", err)
	}
	defer conn.Close(coderws.StatusNormalClosure, "")

	if err := conn.Write(ctx, coderws.MessageText, []byte(`{
		"type":"response.create",
		"model":"gpt-5.3-codex",
		"input":[{"type":"message","role":"user","content":"hello"}]
	}`)); err != nil {
		t.Fatalf("write response.create: %v", err)
	}

	_, firstEvent, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read first event: %v", err)
	}
	if got := payloadEventType(t, firstEvent); got != "response.created" {
		t.Fatalf("first event type = %q, want response.created", got)
	}

	if err := conn.Write(ctx, coderws.MessageText, []byte(`{"type":"response.cancel","response_id":"resp_cancel_1"}`)); err != nil {
		t.Fatalf("write response.cancel: %v", err)
	}

	_, cancelEvent, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read cancel event: %v", err)
	}
	if got := payloadEventType(t, cancelEvent); got != "response.cancelled" {
		t.Fatalf("cancel event type = %q, want response.cancelled", got)
	}
	if got := payloadResponseID(t, cancelEvent); got != "resp_cancel_1" {
		t.Fatalf("cancel event response id = %q, want resp_cancel_1", got)
	}

	select {
	case <-upstreamCanceled:
	case <-time.After(2 * time.Second):
		t.Fatalf("upstream request was not canceled")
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

func payloadEventType(t *testing.T, payload []byte) string {
	t.Helper()
	var event map[string]any
	if err := json.Unmarshal(payload, &event); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	eventType, _ := event["type"].(string)
	return eventType
}

func payloadResponseID(t *testing.T, payload []byte) string {
	t.Helper()
	var event map[string]any
	if err := json.Unmarshal(payload, &event); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if response, ok := event["response"].(map[string]any); ok {
		if id, ok := response["id"].(string); ok {
			return id
		}
	}
	if id, ok := event["response_id"].(string); ok {
		return id
	}
	if id, ok := event["id"].(string); ok {
		return id
	}
	return ""
}
