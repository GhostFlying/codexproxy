package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	coderws "github.com/coder/websocket"
	"github.com/klauspost/compress/zstd"
)

type Config struct {
	Listen                 ListenConfig `json:"listen"`
	ProxyMode              string       `json:"proxyMode"`
	DefaultTarget          string       `json:"defaultTarget"`
	DefaultRewritePrefixTo string       `json:"defaultRewritePrefixTo"`
	Routes                 []Route      `json:"routes"`
	ForwardHeaders         []string     `json:"forwardHeaders"`
	BridgeStatePath        string       `json:"bridgeStatePath"`
	BridgeStateMaxEntries  int          `json:"bridgeStateMaxEntries"`
	MITM                   MITMConfig   `json:"mitm"`
	Debug                  bool         `json:"debug"`
}

type ListenConfig struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

type Route struct {
	Hosts                                   []string `json:"hosts"`
	Prefix                                  string   `json:"prefix"`
	Target                                  string   `json:"target"`
	AuthMode                                string   `json:"authMode"`
	UpstreamAPIKey                          string   `json:"upstreamApiKey"`
	AllowWebsocket                          *bool    `json:"allowWebsocket"`
	BridgeWebsocketToHTTP                   *bool    `json:"bridgeWebsocketToHttp"`
	StripHeaders                            []string `json:"stripHeaders"`
	DropPreviousResponseIDOnBridge          *bool    `json:"dropPreviousResponseIdOnBridge"`
	AutoReferenceFunctionCallOutputOnBridge *bool    `json:"autoReferenceFunctionCallOutputOnBridge"`
	DecodeRequestCompression                *bool    `json:"decodeRequestCompression"`
	MatchWebsocket                          *bool    `json:"matchWebsocket"`
	RewritePrefixTo                         string   `json:"rewritePrefixTo"`
}

type MITMConfig struct {
	Enabled      bool     `json:"enabled"`
	Hosts        []string `json:"hosts"`
	CACertPath   string   `json:"caCertPath"`
	CAKeyPath    string   `json:"caKeyPath"`
	Organization string   `json:"organization"`
}

type ProxyServer struct {
	mode                   string
	defaultTarget          *url.URL
	defaultRewritePrefixTo string
	routes                 []compiledRoute
	forwardHeaders         map[string]struct{}
	forwardAll             bool
	proxies                map[string]*httputil.ReverseProxy
	httpClient             *http.Client
	bridgeState            *responsesWSBridgeStore
	mitm                   *mitmProxy
	debug                  bool
	mu                     sync.Mutex
}

type compiledRoute struct {
	Hosts                                   []string
	Prefix                                  string
	Target                                  *url.URL
	AuthMode                                string
	UpstreamAPIKey                          string
	AllowWebsocket                          bool
	BridgeWebsocketToHTTP                   bool
	StripHeaders                            []string
	DropPreviousResponseIDOnBridge          bool
	AutoReferenceFunctionCallOutputOnBridge bool
	DecodeRequestCompression                bool
	MatchWebsocket                          *bool
	RewritePrefixTo                         string
}

type responsesWSBridgeState struct {
	LastResponseID        string
	FunctionCallsByCallID map[string]map[string]any
	LastReplayInput       []json.RawMessage
	LastReplayInputExists bool
	store                 *responsesWSBridgeStore
}

type responsesWSBridgeTurnCapture struct {
	ResponseID            string
	TerminalEventType     string
	FunctionCallsByCallID map[string]map[string]any
	ReplayInput           []json.RawMessage
	ReplayInputExists     bool
}

type responsesWSBridgePreparedRequest struct {
	Body              []byte
	Model             string
	ReplayInput       []json.RawMessage
	ReplayInputExists bool
	SyntheticResponse []byte
}

type responsesWSClientMessage struct {
	EventType        string
	CancelResponseID string
	Prepared         *responsesWSBridgePreparedRequest
}

type responsesWSBridgeClientRead struct {
	MessageType coderws.MessageType
	Payload     []byte
	Err         error
}

type wsFrameWriter interface {
	Write(context.Context, coderws.MessageType, []byte) error
}

type lockedWSFrameWriter struct {
	conn *coderws.Conn
	mu   sync.Mutex
}

type responsesWSBridgeStore struct {
	path       string
	maxEntries int
	mu         sync.Mutex
	states     map[string]*responsesWSBridgeSnapshot
}

type responsesWSBridgeSnapshot struct {
	ResponseID            string                    `json:"response_id"`
	ReplayInput           []json.RawMessage         `json:"replay_input,omitempty"`
	ReplayInputExists     bool                      `json:"replay_input_exists"`
	FunctionCallsByCallID map[string]map[string]any `json:"function_calls_by_call_id,omitempty"`
	UpdatedAtUnix         int64                     `json:"updated_at_unix"`
}

type mitmProxy struct {
	hosts        []string
	caCertPath   string
	caKeyPath    string
	caTLSCert    tls.Certificate
	caLeaf       *x509.Certificate
	certCache    map[string]*tls.Certificate
	organization string
	mu           sync.Mutex
}

var (
	openAIResponseIDPattern = regexp.MustCompile(`^resp_[A-Za-z0-9_-]{1,256}$`)
	openAIMessageIDPattern  = regexp.MustCompile(`^(msg|message|item|chatcmpl)_[A-Za-z0-9_-]{1,256}$`)
)

func (w *lockedWSFrameWriter) Write(ctx context.Context, msgType coderws.MessageType, payload []byte) error {
	if w == nil || w.conn == nil {
		return net.ErrClosed
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.conn.Write(ctx, msgType, payload)
}

func main() {
	configPath := os.Getenv("CODEX_PROXY_CONFIG")
	if configPath == "" {
		configPath = filepath.Join(".", "config.json")
	}
	if len(os.Args) > 1 {
		configPath = os.Args[1]
	}

	config, err := loadConfig(configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	server, err := newProxyServer(config)
	if err != nil {
		log.Fatalf("init proxy: %v", err)
	}

	addr := fmt.Sprintf("%s:%d", config.Listen.Host, config.Listen.Port)
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           server,
		ReadHeaderTimeout: 30 * time.Second,
	}

	log.Printf("codexproxy listening on http://%s using %s", addr, configPath)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve: %v", err)
	}
}

func loadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}

	if cfg.Listen.Host == "" || cfg.Listen.Port == 0 {
		return Config{}, fmt.Errorf("config requires listen.host and listen.port")
	}
	cfg.ProxyMode = normalizeProxyMode(cfg.ProxyMode)
	if cfg.ProxyMode == "reverse" && cfg.DefaultTarget == "" {
		return Config{}, fmt.Errorf("config requires defaultTarget")
	}
	if cfg.ProxyMode != "reverse" && cfg.ProxyMode != "forward" {
		return Config{}, fmt.Errorf("unsupported proxyMode %q", cfg.ProxyMode)
	}
	if cfg.MITM.Enabled && cfg.ProxyMode != "forward" {
		return Config{}, fmt.Errorf("mitm can only be enabled when proxyMode=forward")
	}
	if cfg.MITM.Enabled && len(cfg.MITM.Hosts) == 0 {
		return Config{}, fmt.Errorf("mitm.hosts is required when mitm.enabled=true")
	}
	if envDebug := os.Getenv("CODEXPROXY_DEBUG"); envDebug != "" {
		parsed, err := strconv.ParseBool(envDebug)
		if err != nil {
			return Config{}, fmt.Errorf("invalid CODEXPROXY_DEBUG: %w", err)
		}
		cfg.Debug = parsed
	}
	return cfg, nil
}

func newProxyServer(config Config) (*ProxyServer, error) {
	var defaultTarget *url.URL
	var err error
	if strings.TrimSpace(config.DefaultTarget) != "" {
		defaultTarget, err = parseTarget(config.DefaultTarget)
		if err != nil {
			return nil, fmt.Errorf("defaultTarget: %w", err)
		}
	}
	bridgeState, err := newResponsesWSBridgeStore(config.BridgeStatePath, config.BridgeStateMaxEntries)
	if err != nil {
		return nil, fmt.Errorf("bridgeStatePath: %w", err)
	}
	var mitm *mitmProxy
	if config.MITM.Enabled {
		mitm, err = newMITMProxy(config.MITM)
		if err != nil {
			return nil, fmt.Errorf("mitm: %w", err)
		}
	}

	routes := make([]compiledRoute, 0, len(config.Routes))
	for _, route := range config.Routes {
		if route.Prefix == "" || route.Target == "" {
			return nil, fmt.Errorf("route requires prefix and target")
		}
		target, err := parseTarget(route.Target)
		if err != nil {
			return nil, fmt.Errorf("route %s: %w", route.Prefix, err)
		}
		authMode := route.AuthMode
		if authMode == "" {
			authMode = "pass"
		}
		if authMode != "pass" && authMode != "override" && authMode != "drop" {
			return nil, fmt.Errorf("route %s: unsupported authMode %q", route.Prefix, authMode)
		}
		if authMode == "override" && route.UpstreamAPIKey == "" {
			return nil, fmt.Errorf("route %s: upstreamApiKey is required when authMode=override", route.Prefix)
		}

		allowWebsocket := true
		if route.AllowWebsocket != nil {
			allowWebsocket = *route.AllowWebsocket
		}

		decodeRequestCompression := false
		if route.DecodeRequestCompression != nil {
			decodeRequestCompression = *route.DecodeRequestCompression
		}

		bridgeWebsocketToHTTP := false
		if route.BridgeWebsocketToHTTP != nil {
			bridgeWebsocketToHTTP = *route.BridgeWebsocketToHTTP
		}

		dropPreviousResponseIDOnBridge := false
		if route.DropPreviousResponseIDOnBridge != nil {
			dropPreviousResponseIDOnBridge = *route.DropPreviousResponseIDOnBridge
		}

		autoReferenceFunctionCallOutputOnBridge := false
		if route.AutoReferenceFunctionCallOutputOnBridge != nil {
			autoReferenceFunctionCallOutputOnBridge = *route.AutoReferenceFunctionCallOutputOnBridge
		}

		compiled := compiledRoute{
			Hosts:                                   append([]string(nil), route.Hosts...),
			Prefix:                                  route.Prefix,
			Target:                                  target,
			AuthMode:                                authMode,
			UpstreamAPIKey:                          route.UpstreamAPIKey,
			AllowWebsocket:                          allowWebsocket,
			BridgeWebsocketToHTTP:                   bridgeWebsocketToHTTP,
			StripHeaders:                            append([]string(nil), route.StripHeaders...),
			DropPreviousResponseIDOnBridge:          dropPreviousResponseIDOnBridge,
			AutoReferenceFunctionCallOutputOnBridge: autoReferenceFunctionCallOutputOnBridge,
			DecodeRequestCompression:                decodeRequestCompression,
			MatchWebsocket:                          route.MatchWebsocket,
			RewritePrefixTo:                         route.RewritePrefixTo,
		}
		applyBridgeRouteDefaults(&compiled, route.DropPreviousResponseIDOnBridge != nil, route.AutoReferenceFunctionCallOutputOnBridge != nil)
		routes = append(routes, compiled)
	}

	headers := make(map[string]struct{}, len(config.ForwardHeaders))
	for _, name := range config.ForwardHeaders {
		if name == "*" {
			return &ProxyServer{
				mode:                   config.ProxyMode,
				defaultTarget:          defaultTarget,
				defaultRewritePrefixTo: config.DefaultRewritePrefixTo,
				routes:                 routes,
				forwardHeaders:         headers,
				forwardAll:             true,
				proxies:                make(map[string]*httputil.ReverseProxy),
				httpClient:             &http.Client{Transport: websocketCapableTransport(http.DefaultTransport)},
				bridgeState:            bridgeState,
				mitm:                   mitm,
				debug:                  config.Debug,
			}, nil
		}
		headers[strings.ToLower(name)] = struct{}{}
	}

	return &ProxyServer{
		mode:                   config.ProxyMode,
		defaultTarget:          defaultTarget,
		defaultRewritePrefixTo: config.DefaultRewritePrefixTo,
		routes:                 routes,
		forwardHeaders:         headers,
		forwardAll:             len(config.ForwardHeaders) == 0,
		proxies:                make(map[string]*httputil.ReverseProxy),
		httpClient:             &http.Client{Transport: websocketCapableTransport(http.DefaultTransport)},
		bridgeState:            bridgeState,
		mitm:                   mitm,
		debug:                  config.Debug,
	}, nil
}

func applyBridgeRouteDefaults(route *compiledRoute, explicitDropPrevious bool, explicitAutoReference bool) {
	if route == nil || !route.BridgeWebsocketToHTTP {
		return
	}
	if !explicitDropPrevious {
		route.DropPreviousResponseIDOnBridge = true
	}
	if !explicitAutoReference {
		route.AutoReferenceFunctionCallOutputOnBridge = true
	}
}

func parseTarget(raw string) (*url.URL, error) {
	target, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if target.Scheme != "http" && target.Scheme != "https" {
		return nil, fmt.Errorf("unsupported target scheme %q", target.Scheme)
	}
	if target.Host == "" {
		return nil, fmt.Errorf("target host is required")
	}
	return target, nil
}

func (p *ProxyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.mode == "forward" {
		p.serveForwardHTTP(w, r)
		return
	}

	route := p.pickRoute(hostWithoutPort(r.Host), requestPath(r), isWebSocketUpgrade(r))
	if route.Target == nil {
		route = p.reverseDefaultRoute()
	}
	p.serveWithRoute(w, r, route)
}

func (p *ProxyServer) serveForwardHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleForwardConnect(w, r)
		return
	}

	route, err := p.forwardRouteForRequest(r, false)
	if err != nil {
		writeBadRequest(w, err)
		return
	}
	p.serveWithRoute(w, r, route)
}

func (p *ProxyServer) serveWithRoute(w http.ResponseWriter, r *http.Request, route compiledRoute) {
	start := time.Now()
	debugID := p.makeRequestID()
	p.logIncoming(debugID, r, route)

	if err := adaptRequestForRoute(r, route); err != nil {
		p.debugf("%s request adaptation failed route=%s err=%v", debugID, route.Prefix, err)
		writeBadRequest(w, err)
		return
	}

	if isWebSocketUpgrade(r) && !route.AllowWebsocket {
		p.debugf("%s websocket rejected route=%s reason=allowWebsocket:false", debugID, route.Prefix)
		writeUnsupportedWebSocket(w, route.Prefix)
		return
	}
	if isWebSocketUpgrade(r) && route.BridgeWebsocketToHTTP {
		p.debugf("%s websocket bridge route=%s target=%s", debugID, route.Prefix, route.Target.String())
		p.handleResponsesWebSocketBridge(w, r, route)
		p.logCompleted(debugID, route, http.StatusSwitchingProtocols, time.Since(start))
		return
	}

	proxy := p.proxyForRoute(route)
	rw := &statusCapturingResponseWriter{ResponseWriter: w, status: http.StatusOK}
	proxy.ServeHTTP(rw, r)
	p.logCompleted(debugID, route, rw.status, time.Since(start))
}

func (p *ProxyServer) reverseDefaultRoute() compiledRoute {
	return compiledRoute{
		Prefix:          "*",
		Target:          p.defaultTarget,
		AuthMode:        "pass",
		AllowWebsocket:  true,
		RewritePrefixTo: p.defaultRewritePrefixTo,
	}
}

func (p *ProxyServer) forwardRouteForRequest(r *http.Request, assumeTLS bool) (compiledRoute, error) {
	host := hostWithoutPort(requestHost(r))
	route := p.pickRoute(host, requestPath(r), isWebSocketUpgrade(r))
	if route.Target != nil {
		return route, nil
	}

	target, err := targetURLFromForwardRequest(r, assumeTLS)
	if err != nil {
		return compiledRoute{}, err
	}
	return compiledRoute{
		Prefix:         "*",
		Target:         target,
		AuthMode:       "pass",
		AllowWebsocket: true,
	}, nil
}

func (p *ProxyServer) pickRoute(host string, path string, websocket bool) compiledRoute {
	for _, route := range p.routes {
		if !routeMatchesHost(route, host) {
			continue
		}
		if !strings.HasPrefix(path, route.Prefix) {
			continue
		}
		if route.MatchWebsocket != nil && *route.MatchWebsocket != websocket {
			continue
		}
		return route
	}
	return compiledRoute{}
}

func (p *ProxyServer) proxyForRoute(route compiledRoute) *httputil.ReverseProxy {
	key := route.Target.String() + "|" + route.AuthMode + "|" + route.UpstreamAPIKey + "|" + route.RewritePrefixTo

	p.mu.Lock()
	defer p.mu.Unlock()

	if proxy, ok := p.proxies[key]; ok {
		return proxy
	}

	proxy := httputil.NewSingleHostReverseProxy(route.Target)
	proxy.FlushInterval = 50 * time.Millisecond
	proxy.Director = func(req *http.Request) {
		originalHost := req.Host
		rewriteRequestURL(req, route)
		req.Host = route.Target.Host
		req.Header = copyHeaders(req.Header)
		if !p.forwardAll {
			req.Header = filterHeaders(req.Header, p.forwardHeaders)
		}
		applyAuthPolicy(req.Header, route)
		stripConfiguredHeaders(req.Header, route.StripHeaders)
		ensureResponsesV2RequestHeaders(req.Header, req.URL.Path)
		if originalHost != "" {
			req.Header.Set("X-Forwarded-Host", originalHost)
		}
		if req.TLS != nil {
			req.Header.Set("X-Forwarded-Proto", "https")
		} else {
			req.Header.Set("X-Forwarded-Proto", "http")
		}
		appendForwardedFor(req)
		if p.debug {
			p.debugf(
				"proxy route=%s upstream=%s method=%s path=%s auth=%s ws=%t headers=%s",
				route.Prefix,
				route.Target.String(),
				req.Method,
				req.URL.String(),
				describeAuthMode(route),
				isWebSocketUpgrade(req),
				summarizeHeaders(req.Header),
			)
		}
	}
	proxy.ModifyResponse = func(resp *http.Response) error {
		resp.Header.Del("Content-Length")
		if p.debug {
			preview := ""
			if resp.StatusCode >= 400 {
				var truncated bool
				var err error
				preview, truncated, err = previewResponseBody(resp, 4096)
				if err != nil {
					preview = "<preview_error:" + err.Error() + ">"
				} else if truncated {
					preview += "...<truncated>"
				}
			}
			p.debugf(
				"upstream response route=%s status=%d content-type=%q body=%q",
				route.Prefix,
				resp.StatusCode,
				resp.Header.Get("Content-Type"),
				preview,
			)
		}
		return nil
	}
	proxy.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, err error) {
		if p.debug {
			p.debugf("proxy error route=%s target=%s err=%v", route.Prefix, route.Target.String(), err)
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, fmt.Sprintf(`{"error":"bad_gateway","message":%q}`, err.Error()))
	}
	proxy.Transport = websocketCapableTransport(http.DefaultTransport)

	p.proxies[key] = proxy
	return proxy
}

type statusCapturingResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusCapturingResponseWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *statusCapturingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("underlying ResponseWriter (%T) does not support hijacking", w.ResponseWriter)
	}
	return hj.Hijack()
}

func (w *statusCapturingResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func applyAuthPolicy(headers http.Header, route compiledRoute) {
	switch route.AuthMode {
	case "override":
		headers.Set("Authorization", "Bearer "+route.UpstreamAPIKey)
	case "drop":
		headers.Del("Authorization")
	}
}

func adaptRequestForRoute(req *http.Request, route compiledRoute) error {
	if !route.DecodeRequestCompression {
		return nil
	}

	encoding := strings.ToLower(strings.TrimSpace(req.Header.Get("Content-Encoding")))
	switch encoding {
	case "":
		return nil
	case "zstd":
		reader, err := zstd.NewReader(req.Body)
		if err != nil {
			return fmt.Errorf("create zstd reader: %w", err)
		}
		defer reader.Close()

		body, err := io.ReadAll(reader)
		if err != nil {
			return fmt.Errorf("decode zstd body: %w", err)
		}

		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.Header.Del("Content-Encoding")
		req.Header.Set("Content-Length", strconv.Itoa(len(body)))
		return nil
	default:
		return fmt.Errorf("unsupported content-encoding for route adaptation: %s", encoding)
	}
}

func rewriteRequestURL(req *http.Request, route compiledRoute) {
	target := route.Target
	basePath := strings.TrimRight(target.Path, "/")
	path := req.URL.Path
	if route.RewritePrefixTo != "" && strings.HasPrefix(path, route.Prefix) {
		path = route.RewritePrefixTo + strings.TrimPrefix(path, route.Prefix)
		if path == "" {
			path = "/"
		}
	}
	req.URL.Scheme = target.Scheme
	req.URL.Host = target.Host
	req.URL.Path = singleJoiningSlash(basePath, rewriteRoutePath(path, route))
	req.URL.RawPath = req.URL.EscapedPath()
	if target.RawQuery == "" || req.URL.RawQuery == "" {
		req.URL.RawQuery = target.RawQuery + req.URL.RawQuery
	} else {
		req.URL.RawQuery = target.RawQuery + "&" + req.URL.RawQuery
	}
}

func singleJoiningSlash(a, b string) string {
	aslash := strings.HasSuffix(a, "/")
	bslash := strings.HasPrefix(b, "/")
	switch {
	case aslash && bslash:
		return a + b[1:]
	case !aslash && !bslash:
		if a == "" {
			return b
		}
		return a + "/" + b
	default:
		return a + b
	}
}

func filterHeaders(src http.Header, allow map[string]struct{}) http.Header {
	dst := make(http.Header)
	for key, values := range src {
		if _, ok := allow[strings.ToLower(key)]; !ok {
			continue
		}
		for _, value := range values {
			dst.Add(key, value)
		}
	}
	return dst
}

func copyHeaders(src http.Header) http.Header {
	dst := make(http.Header, len(src))
	for key, values := range src {
		copied := make([]string, len(values))
		copy(copied, values)
		dst[key] = copied
	}
	return dst
}

func stripHopByHopHeaders(headers http.Header) {
	for _, name := range []string{
		"Connection",
		"Proxy-Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"Proxy-Authorization",
		"Te",
		"Trailer",
		"Transfer-Encoding",
	} {
		headers.Del(name)
	}
}

func appendForwardedFor(req *http.Request) {
	clientIP, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		clientIP = req.RemoteAddr
	}
	if clientIP == "" {
		return
	}

	if prior := req.Header.Get("X-Forwarded-For"); prior != "" {
		req.Header.Set("X-Forwarded-For", prior+", "+clientIP)
		return
	}
	req.Header.Set("X-Forwarded-For", clientIP)
}

func isWebSocketUpgrade(req *http.Request) bool {
	return strings.EqualFold(req.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(req.Header.Get("Connection")), "upgrade")
}

func writeUnsupportedWebSocket(w http.ResponseWriter, prefix string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = io.WriteString(w, fmt.Sprintf(
		`{"error":"websocket_not_supported","message":"route %q only supports HTTP upstreams; WebSocket cannot be losslessly converted to Responses/HTTP"}`,
		prefix,
	))
}

func writeBadRequest(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_, _ = io.WriteString(w, fmt.Sprintf(
		`{"error":"bad_request","message":%q}`,
		err.Error(),
	))
}

func (p *ProxyServer) makeRequestID() string {
	return fmt.Sprintf("req_%d", time.Now().UnixNano())
}

func (p *ProxyServer) logIncoming(id string, r *http.Request, route compiledRoute) {
	if !p.debug {
		return
	}

	p.debugf(
		"%s incoming remote=%s method=%s path=%s route=%s target=%s ws=%t auth-in=%t headers=%s",
		id,
		r.RemoteAddr,
		r.Method,
		r.URL.String(),
		route.Prefix,
		routeTargetString(route),
		isWebSocketUpgrade(r),
		r.Header.Get("Authorization") != "",
		summarizeHeaders(r.Header),
	)
}

func (p *ProxyServer) logCompleted(id string, route compiledRoute, status int, elapsed time.Duration) {
	if !p.debug {
		return
	}

	p.debugf(
		"%s completed route=%s status=%d duration_ms=%d auth-out=%s",
		id,
		route.Prefix,
		status,
		elapsed.Milliseconds(),
		describeAuthMode(route),
	)
}

func (p *ProxyServer) debugf(format string, args ...any) {
	if !p.debug {
		return
	}
	log.Printf("[debug] "+format, args...)
}

func describeAuthMode(route compiledRoute) string {
	switch route.AuthMode {
	case "override":
		return "override:bearer"
	case "drop":
		return "drop"
	default:
		return "pass"
	}
}

func routeTargetString(route compiledRoute) string {
	if route.Target == nil {
		return "<nil>"
	}
	return route.Target.String()
}

func summarizeHeaders(headers http.Header) string {
	parts := make([]string, 0, len(headers))
	for key, values := range headers {
		lower := strings.ToLower(key)
		value := strings.Join(values, ",")
		switch lower {
		case "authorization":
			if value != "" {
				value = "<redacted>"
			}
		case "cookie":
			if value != "" {
				value = "<redacted>"
			}
		}
		parts = append(parts, key+"="+value)
	}
	return strings.Join(parts, "; ")
}

func previewResponseBody(resp *http.Response, limit int64) (string, bool, error) {
	if resp.Body == nil {
		return "", false, nil
	}

	buf, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return "", false, err
	}
	truncated := int64(len(buf)) > limit
	previewBytes := buf
	if truncated {
		previewBytes = buf[:limit]
	}
	resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buf), resp.Body))
	return string(previewBytes), truncated, nil
}

func websocketCapableTransport(base http.RoundTripper) http.RoundTripper {
	transport, ok := base.(*http.Transport)
	if !ok {
		return base
	}

	clone := transport.Clone()
	// The proxy must talk to upstreams directly. If it inherits HTTPS_PROXY/ALL_PROXY
	// from the shell used to launch codexproxy, unmatched chatgpt.com traffic can loop
	// back into the local proxy and break MCP/bootstrap requests such as /backend-api/wham/apps.
	clone.Proxy = nil
	clone.ForceAttemptHTTP2 = true
	clone.MaxIdleConns = 100
	clone.IdleConnTimeout = 90 * time.Second
	clone.TLSHandshakeTimeout = 10 * time.Second
	return clone
}

func normalizeProxyMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "reverse":
		return "reverse"
	case "forward":
		return "forward"
	default:
		return strings.ToLower(strings.TrimSpace(mode))
	}
}

func routeMatchesHost(route compiledRoute, host string) bool {
	if len(route.Hosts) == 0 {
		return true
	}
	for _, pattern := range route.Hosts {
		if hostMatchesPattern(host, pattern) {
			return true
		}
	}
	return false
}

func hostMatchesPattern(host string, pattern string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if host == "" || pattern == "" {
		return false
	}
	if pattern == "*" {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*")
		return strings.HasSuffix(host, suffix) && host != strings.TrimPrefix(suffix, ".")
	}
	return host == pattern
}

func requestPath(r *http.Request) string {
	if r == nil || r.URL == nil || r.URL.Path == "" {
		return "/"
	}
	return r.URL.Path
}

func isResponsesV2Path(path string) bool {
	path = strings.TrimSpace(path)
	if path == "" {
		return false
	}
	if path == "/responses" || strings.HasPrefix(path, "/responses/") {
		return true
	}
	if path == "/v1/responses" || strings.HasPrefix(path, "/v1/responses/") {
		return true
	}
	if path == "/backend-api/codex/responses" || strings.HasPrefix(path, "/backend-api/codex/responses/") {
		return true
	}
	return false
}

func requestHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	if r.URL != nil && strings.TrimSpace(r.URL.Host) != "" {
		return r.URL.Host
	}
	return r.Host
}

func hostWithoutPort(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if strings.HasPrefix(host, "[") {
		parsedHost, _, err := net.SplitHostPort(host)
		if err == nil {
			return strings.Trim(strings.ToLower(parsedHost), "[]")
		}
		return strings.Trim(strings.ToLower(host), "[]")
	}
	parsedHost, _, err := net.SplitHostPort(host)
	if err == nil {
		return strings.ToLower(parsedHost)
	}
	return strings.ToLower(host)
}

func targetURLFromForwardRequest(r *http.Request, assumeTLS bool) (*url.URL, error) {
	if r == nil {
		return nil, errors.New("missing request")
	}
	scheme := strings.ToLower(strings.TrimSpace(r.URL.Scheme))
	if scheme == "" {
		if assumeTLS {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	host := strings.TrimSpace(requestHost(r))
	if host == "" {
		return nil, errors.New("forward proxy request is missing target host")
	}
	return parseTarget(scheme + "://" + host)
}

func rewriteRoutePath(path string, route compiledRoute) string {
	if route.RewritePrefixTo == "" {
		return path
	}

	if route.Prefix == "*" {
		return rewriteDefaultProxyPath(path, route.RewritePrefixTo)
	}

	if !strings.HasPrefix(path, route.Prefix) {
		return path
	}

	rewritten := route.RewritePrefixTo + strings.TrimPrefix(path, route.Prefix)
	if rewritten == "" {
		return "/"
	}
	return rewritten
}

func rewriteDefaultProxyPath(path string, rewritePrefix string) string {
	trimmed := strings.TrimPrefix(path, "/v1")
	if trimmed == path {
		trimmed = path
	}
	rewritten := rewritePrefix + trimmed
	if rewritten == "" {
		return "/"
	}
	return rewritten
}

func (p *ProxyServer) handleResponsesWebSocketBridge(w http.ResponseWriter, r *http.Request, route compiledRoute) {
	ctx := r.Context()
	wsConn, err := coderws.Accept(w, r, &coderws.AcceptOptions{
		CompressionMode: coderws.CompressionContextTakeover,
	})
	if err != nil {
		p.debugf("websocket accept failed route=%s err=%v", route.Prefix, err)
		return
	}
	defer wsConn.CloseNow()
	wsConn.SetReadLimit(16 * 1024 * 1024)
	wsWriter := &lockedWSFrameWriter{conn: wsConn}
	state := &responsesWSBridgeState{
		FunctionCallsByCallID: make(map[string]map[string]any),
		store:                 p.bridgeState,
	}
	clientReads := make(chan responsesWSBridgeClientRead, 1)
	go func() {
		defer close(clientReads)
		for {
			msgType, payload, readErr := wsConn.Read(ctx)
			clientReads <- responsesWSBridgeClientRead{
				MessageType: msgType,
				Payload:     payload,
				Err:         readErr,
			}
			if readErr != nil {
				return
			}
		}
	}()

	type bridgeTurnResult struct {
		Capture *responsesWSBridgeTurnCapture
		Err     error
	}

	var (
		activeTurnDone            chan bridgeTurnResult
		activeTurnCancel          context.CancelFunc
		activeTurnRequest         *responsesWSBridgePreparedRequest
		activeTurnModel           string
		activeTurnCancelRequested bool
	)

	for {
		select {
		case read, ok := <-clientReads:
			if !ok {
				if activeTurnCancel != nil {
					activeTurnCancel()
				}
				return
			}
			if read.Err != nil {
				if activeTurnCancel != nil {
					activeTurnCancel()
				}
				if coderws.CloseStatus(read.Err) != -1 && coderws.CloseStatus(read.Err) != coderws.StatusNormalClosure {
					p.debugf("websocket client read failed route=%s err=%v", route.Prefix, read.Err)
				}
				return
			}
			if read.MessageType != coderws.MessageText && read.MessageType != coderws.MessageBinary {
				if activeTurnCancel != nil {
					activeTurnCancel()
				}
				_ = wsConn.Close(coderws.StatusPolicyViolation, "unsupported websocket message type")
				return
			}

			clientMessage, parseErr := parseResponsesWebSocketClientMessage(read.Payload, route, state)
			if parseErr != nil {
				if activeTurnCancel != nil {
					activeTurnCancel()
				}
				_ = wsConn.Close(coderws.StatusPolicyViolation, parseErr.Error())
				return
			}

			switch clientMessage.EventType {
			case "response.cancel":
				if activeTurnCancel == nil {
					if err := p.writeWSLocalErrorFrame(ctx, wsWriter, "response_cancel_without_active_turn", "no active response is in progress"); err != nil {
						p.debugf("websocket local error write failed route=%s err=%v", route.Prefix, err)
						return
					}
					continue
				}
				activeTurnCancelRequested = true
				activeTurnCancel()
			case "response.create":
				if activeTurnCancel != nil {
					if err := p.writeWSLocalErrorFrame(ctx, wsWriter, "response_already_in_progress", "a prior response is still streaming on this HTTP bridge"); err != nil {
						p.debugf("websocket local error write failed route=%s err=%v", route.Prefix, err)
						return
					}
					continue
				}
				prepared := clientMessage.Prepared
				if prepared == nil {
					if err := p.writeWSLocalErrorFrame(ctx, wsWriter, "invalid_request_error", "missing response.create payload"); err != nil {
						p.debugf("websocket local error write failed route=%s err=%v", route.Prefix, err)
						return
					}
					continue
				}
				if len(prepared.SyntheticResponse) > 0 {
					writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
					writeErr := wsWriter.Write(writeCtx, coderws.MessageText, prepared.SyntheticResponse)
					cancel()
					if writeErr != nil {
						p.debugf("websocket synthetic response write failed route=%s err=%v", route.Prefix, writeErr)
						return
					}
					turnCapture := newResponsesWSBridgeTurnCapture()
					turnCapture.ReplayInput = cloneRawMessages(prepared.ReplayInput)
					turnCapture.ReplayInputExists = prepared.ReplayInputExists
					captureResponsesEvent(turnCapture, prepared.SyntheticResponse)
					state.ApplyTurnCapture(turnCapture)
					continue
				}

				turnCtx, turnCancel := context.WithCancel(ctx)
				done := make(chan bridgeTurnResult, 1)
				activeTurnDone = done
				activeTurnCancel = turnCancel
				activeTurnRequest = prepared
				activeTurnModel = prepared.Model
				activeTurnCancelRequested = false

				go func(preparedRequest *responsesWSBridgePreparedRequest) {
					turnCapture, turnErr := p.forwardResponsesWebSocketTurn(turnCtx, wsWriter, r, route, preparedRequest.Body)
					done <- bridgeTurnResult{
						Capture: turnCapture,
						Err:     turnErr,
					}
				}(prepared)
			default:
				if err := p.writeWSLocalErrorFrame(ctx, wsWriter, "unsupported_websocket_request", "unsupported websocket request type"); err != nil {
					p.debugf("websocket local error write failed route=%s err=%v", route.Prefix, err)
					return
				}
			}
		case result := <-activeTurnDone:
			if activeTurnCancel != nil {
				activeTurnCancel()
			}
			prepared := activeTurnRequest
			cancelRequested := activeTurnCancelRequested
			model := activeTurnModel
			activeTurnDone = nil
			activeTurnCancel = nil
			activeTurnRequest = nil
			activeTurnModel = ""
			activeTurnCancelRequested = false

			turnCapture := result.Capture
			if turnCapture == nil {
				turnCapture = newResponsesWSBridgeTurnCapture()
			}

			if cancelRequested && isBridgeCancellation(result.Err) {
				if !hasResponsesWSTerminalEvent(turnCapture.TerminalEventType) {
					cancelFrame := buildSyntheticCanceledResponsesEvent(turnCapture.ResponseID, model)
					writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
					writeErr := wsWriter.Write(writeCtx, coderws.MessageText, cancelFrame)
					cancel()
					if writeErr != nil {
						p.debugf("websocket cancel response write failed route=%s err=%v", route.Prefix, writeErr)
						return
					}
					captureResponsesEvent(turnCapture, cancelFrame)
				}
				continue
			}

			if result.Err != nil {
				p.debugf("websocket bridge turn failed route=%s err=%v", route.Prefix, result.Err)
				errorFrame := buildWSUpstreamErrorFrame(http.StatusBadGateway, result.Err.Error(), nil)
				writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				_ = wsWriter.Write(writeCtx, coderws.MessageText, errorFrame)
				cancel()
				continue
			}

			if prepared != nil {
				turnCapture.ReplayInput = cloneRawMessages(prepared.ReplayInput)
				turnCapture.ReplayInputExists = prepared.ReplayInputExists
			}
			state.ApplyTurnCapture(turnCapture)
		}
	}
}

func normalizeResponsesWebSocketPayload(payload []byte, route compiledRoute, state *responsesWSBridgeState) (*responsesWSBridgePreparedRequest, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return nil, errors.New("empty websocket request payload")
	}

	var request map[string]any
	if err := json.Unmarshal(trimmed, &request); err != nil {
		return nil, errors.New("invalid websocket request payload")
	}
	return normalizeResponsesWebSocketPayloadMap(request, route, state)
}

func parseResponsesWebSocketClientMessage(payload []byte, route compiledRoute, state *responsesWSBridgeState) (*responsesWSClientMessage, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return nil, errors.New("empty websocket request payload")
	}

	var request map[string]any
	if err := json.Unmarshal(trimmed, &request); err != nil {
		return nil, errors.New("invalid websocket request payload")
	}

	eventType, _ := request["type"].(string)
	switch strings.TrimSpace(eventType) {
	case "", "response.create":
		prepared, err := normalizeResponsesWebSocketPayloadMap(request, route, state)
		if err != nil {
			return nil, err
		}
		return &responsesWSClientMessage{
			EventType: "response.create",
			Prepared:  prepared,
		}, nil
	case "response.cancel":
		responseID, _ := request["response_id"].(string)
		return &responsesWSClientMessage{
			EventType:        "response.cancel",
			CancelResponseID: strings.TrimSpace(responseID),
		}, nil
	case "response.append":
		return nil, errors.New("response.append is not supported in ws v2; use response.create with previous_response_id")
	default:
		return nil, fmt.Errorf("unsupported websocket request type: %s", eventType)
	}
}

func normalizeResponsesWebSocketPayloadMap(request map[string]any, route compiledRoute, state *responsesWSBridgeState) (*responsesWSBridgePreparedRequest, error) {
	eventType, _ := request["type"].(string)
	switch strings.TrimSpace(eventType) {
	case "", "response.create":
		delete(request, "type")
	case "response.append":
		return nil, errors.New("response.append is not supported in ws v2; use response.create with previous_response_id")
	default:
		return nil, fmt.Errorf("unsupported websocket request type: %s", eventType)
	}
	if _, ok := request["model"]; !ok {
		return nil, errors.New("model is required in response.create payload")
	}
	model, _ := request["model"].(string)
	model = strings.TrimSpace(model)
	if model == "" {
		return nil, errors.New("model is required in response.create payload")
	}

	previousResponseID, _ := request["previous_response_id"].(string)
	previousResponseID = strings.TrimSpace(previousResponseID)
	if previousResponseID != "" && isOpenAIPreviousResponseIDLikelyMessageID(previousResponseID) {
		return nil, errors.New("previous_response_id must be a response.id (resp_*), not a message id")
	}
	hadPreviousResponseID := previousResponseID != ""
	if hadPreviousResponseID && state != nil {
		state.HydrateFromStore(previousResponseID)
	}
	if route.DropPreviousResponseIDOnBridge {
		delete(request, "previous_response_id")
	}
	if route.AutoReferenceFunctionCallOutputOnBridge {
		if err := enrichFunctionCallOutputForHTTPBridge(request, state); err != nil {
			return nil, err
		}
	}
	replayInput, replayInputExists, err := buildHTTPBridgeReplayInputSequence(state, request, hadPreviousResponseID)
	if err != nil {
		return nil, err
	}
	if !hadPreviousResponseID && (!replayInputExists || len(replayInput) == 0) {
		return &responsesWSBridgePreparedRequest{
			Model:             model,
			ReplayInput:       cloneRawMessages(replayInput),
			ReplayInputExists: replayInputExists,
			SyntheticResponse: buildSyntheticEmptyResponsesEvent(request),
		}, nil
	}
	if replayInputExists {
		if hadPreviousResponseID && len(replayInput) == 0 {
			delete(request, "input")
		} else {
			request["input"] = replayInput
		}
	}

	// Responses WS clients expect event streams; force HTTP upstream into SSE mode.
	request["stream"] = true

	body, err := json.Marshal(request)
	if err != nil {
		return nil, errors.New("invalid websocket request payload")
	}
	return &responsesWSBridgePreparedRequest{
		Model:             model,
		Body:              body,
		ReplayInput:       cloneRawMessages(replayInput),
		ReplayInputExists: replayInputExists,
	}, nil
}

func buildSyntheticEmptyResponsesEvent(request map[string]any) []byte {
	model, _ := request["model"].(string)
	model = strings.TrimSpace(model)
	if model == "" {
		model = "unknown"
	}
	responseID := fmt.Sprintf("resp_codexproxy_empty_%d", time.Now().UnixNano())
	frame, _ := json.Marshal(map[string]any{
		"type": "response.completed",
		"response": map[string]any{
			"id":     responseID,
			"object": "response",
			"model":  model,
			"status": "completed",
			"output": []any{},
		},
	})
	return frame
}

func buildSyntheticCanceledResponsesEvent(responseID string, model string) []byte {
	responseID = strings.TrimSpace(responseID)
	if responseID == "" {
		responseID = fmt.Sprintf("resp_codexproxy_cancelled_%d", time.Now().UnixNano())
	}
	model = strings.TrimSpace(model)
	if model == "" {
		model = "unknown"
	}
	frame, _ := json.Marshal(map[string]any{
		"type": "response.cancelled",
		"response": map[string]any{
			"id":     responseID,
			"object": "response",
			"model":  model,
			"status": "cancelled",
			"output": []any{},
		},
	})
	return frame
}

func buildHTTPBridgeReplayInputSequence(
	state *responsesWSBridgeState,
	request map[string]any,
	hadPreviousResponseID bool,
) ([]json.RawMessage, bool, error) {
	currentItems, currentExists, err := extractRawInputSequenceFromMap(request)
	if err != nil {
		return nil, false, err
	}
	if !hadPreviousResponseID {
		return cloneRawMessages(currentItems), currentExists, nil
	}
	if state == nil || !state.LastReplayInputExists {
		if !currentExists || len(currentItems) == 0 {
			return nil, false, errors.New("cannot bridge previous_response_id to HTTP: no replay input is available for this response")
		}
		return cloneRawMessages(currentItems), currentExists, nil
	}
	if !currentExists || len(currentItems) == 0 {
		if len(state.LastReplayInput) == 0 {
			return nil, false, errors.New("cannot bridge previous_response_id to HTTP: replay input is empty")
		}
		return cloneRawMessages(state.LastReplayInput), true, nil
	}
	if rawItemsHavePrefix(currentItems, state.LastReplayInput) {
		return cloneRawMessages(currentItems), true, nil
	}
	merged := make([]json.RawMessage, 0, len(state.LastReplayInput)+len(currentItems))
	merged = append(merged, cloneRawMessages(state.LastReplayInput)...)
	merged = append(merged, cloneRawMessages(currentItems)...)
	return merged, true, nil
}

func enrichFunctionCallOutputForHTTPBridge(request map[string]any, state *responsesWSBridgeState) error {
	rawInput, ok := request["input"]
	if !ok || rawInput == nil {
		return nil
	}

	input, ok := rawInput.([]any)
	if !ok {
		return nil
	}

	callIDs := make([]string, 0, len(input))
	seenCallIDs := make(map[string]struct{})
	referencedIDs := make(map[string]struct{})
	hasToolCallContext := make(map[string]struct{})

	for _, item := range input {
		itemMap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		itemType, _ := itemMap["type"].(string)
		switch strings.TrimSpace(itemType) {
		case "function_call", "tool_call":
			callID, _ := itemMap["call_id"].(string)
			callID = strings.TrimSpace(callID)
			if callID != "" {
				hasToolCallContext[callID] = struct{}{}
			}
		case "function_call_output":
			callID, _ := itemMap["call_id"].(string)
			callID = strings.TrimSpace(callID)
			if callID == "" {
				return errors.New("function_call_output requires non-empty call_id on HTTP bridge requests")
			}
			if _, exists := seenCallIDs[callID]; !exists {
				seenCallIDs[callID] = struct{}{}
				callIDs = append(callIDs, callID)
			}
		case "item_reference":
			idValue, _ := itemMap["id"].(string)
			idValue = strings.TrimSpace(idValue)
			if idValue != "" {
				referencedIDs[idValue] = struct{}{}
			}
		}
	}

	if len(callIDs) == 0 {
		return nil
	}

	prefixItems := make([]any, 0, len(callIDs)*2)
	for _, callID := range callIDs {
		if _, ok := hasToolCallContext[callID]; ok {
			continue
		}
		if cached := state.LookupFunctionCall(callID); cached != nil {
			prefixItems = append(prefixItems, cloneJSONMap(cached))
			continue
		}
		if _, ok := referencedIDs[callID]; ok {
			continue
		}
		prefixItems = append(prefixItems, map[string]any{
			"type": "item_reference",
			"id":   callID,
		})
	}

	if len(prefixItems) == 0 {
		return nil
	}

	request["input"] = append(prefixItems, input...)
	return nil
}

func (p *ProxyServer) forwardResponsesWebSocketTurn(
	ctx context.Context,
	wsConn wsFrameWriter,
	originalReq *http.Request,
	route compiledRoute,
	body []byte,
) (*responsesWSBridgeTurnCapture, error) {
	upstreamReq, err := p.buildWebSocketBridgeHTTPRequest(ctx, originalReq, route, body)
	if err != nil {
		return nil, err
	}

	resp, err := p.httpClient.Do(upstreamReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errorBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return newResponsesWSBridgeTurnCapture(), p.writeWebSocketErrorFrame(ctx, wsConn, resp.StatusCode, errorBody)
	}

	contentType := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	switch {
	case strings.Contains(contentType, "text/event-stream"):
		return relaySSEToWebSocket(ctx, wsConn, resp.Body)
	case strings.Contains(contentType, "application/json"):
		payload, err := io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
		frame, capture, err := wrapJSONResponseAsWSEvent(payload)
		if err != nil {
			return nil, err
		}
		writeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := wsConn.Write(writeCtx, coderws.MessageText, frame); err != nil {
			return nil, err
		}
		return capture, nil
	default:
		payload, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return nil, fmt.Errorf("unsupported upstream content-type %q body=%q", contentType, string(payload))
	}
}

func (p *ProxyServer) buildWebSocketBridgeHTTPRequest(
	ctx context.Context,
	originalReq *http.Request,
	route compiledRoute,
	body []byte,
) (*http.Request, error) {
	targetURL := *originalReq.URL
	targetURL.Scheme = route.Target.Scheme
	targetURL.Host = route.Target.Host
	targetURL.Path = singleJoiningSlash(strings.TrimRight(route.Target.Path, "/"), rewriteRoutePath(originalReq.URL.Path, route))
	targetURL.RawPath = targetURL.EscapedPath()
	if route.Target.RawQuery == "" || targetURL.RawQuery == "" {
		targetURL.RawQuery = route.Target.RawQuery + targetURL.RawQuery
	} else {
		targetURL.RawQuery = route.Target.RawQuery + "&" + targetURL.RawQuery
	}

	upstreamReq, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	headers := copyHeaders(originalReq.Header)
	if !p.forwardAll {
		headers = filterHeaders(headers, p.forwardHeaders)
	}
	stripHopByHopHeaders(headers)
	stripWebSocketHeaders(headers)
	applyAuthPolicy(headers, route)
	stripConfiguredHeaders(headers, route.StripHeaders)
	ensureResponsesV2RequestHeaders(headers, targetURL.Path)
	headers.Set("Content-Type", "application/json")
	headers.Set("Accept", "text/event-stream")
	headers.Set("Content-Length", strconv.Itoa(len(body)))
	headers.Set("X-Forwarded-Host", originalReq.Host)
	if originalReq.TLS != nil {
		headers.Set("X-Forwarded-Proto", "https")
	} else {
		headers.Set("X-Forwarded-Proto", "http")
	}
	upstreamReq.Header = headers
	upstreamReq.Host = route.Target.Host
	upstreamReq.RemoteAddr = originalReq.RemoteAddr
	appendForwardedFor(upstreamReq)
	return upstreamReq, nil
}

func stripWebSocketHeaders(headers http.Header) {
	for _, name := range []string{
		"Sec-WebSocket-Key",
		"Sec-WebSocket-Version",
		"Sec-WebSocket-Protocol",
		"Sec-WebSocket-Extensions",
		"Upgrade",
	} {
		headers.Del(name)
	}
}

func stripConfiguredHeaders(headers http.Header, names []string) {
	for _, name := range names {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" {
			continue
		}
		headers.Del(trimmed)
	}
}

func ensureResponsesV2RequestHeaders(headers http.Header, path string) {
	if headers == nil || !isResponsesV2Path(path) {
		return
	}
	if strings.TrimSpace(headers.Get("OpenAI-Beta")) == "" {
		headers.Set("OpenAI-Beta", "responses=experimental")
	}
}

func relaySSEToWebSocket(ctx context.Context, wsConn wsFrameWriter, body io.Reader) (*responsesWSBridgeTurnCapture, error) {
	reader := bufio.NewReader(body)
	var dataLines []string
	capture := newResponsesWSBridgeTurnCapture()

	flushEvent := func() error {
		if len(dataLines) == 0 {
			return nil
		}
		data := strings.Join(dataLines, "\n")
		dataLines = dataLines[:0]
		if data == "" || data == "[DONE]" {
			return nil
		}
		captureResponsesEvent(capture, []byte(data))
		writeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := wsConn.Write(writeCtx, coderws.MessageText, []byte(data))
		cancel()
		return err
	}

	for {
		line, err := reader.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return capture, err
		}

		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if flushErr := flushEvent(); flushErr != nil {
				return capture, flushErr
			}
		} else if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}

		if errors.Is(err, io.EOF) {
			if flushErr := flushEvent(); flushErr != nil {
				return capture, flushErr
			}
			return capture, nil
		}
	}
}

func wrapJSONResponseAsWSEvent(payload []byte) ([]byte, *responsesWSBridgeTurnCapture, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return nil, nil, errors.New("empty upstream response body")
	}

	var response map[string]any
	if err := json.Unmarshal(trimmed, &response); err != nil {
		return nil, nil, err
	}
	capture := newResponsesWSBridgeTurnCapture()
	captureResponseObject(capture, response)
	if eventType, _ := response["type"].(string); strings.TrimSpace(eventType) != "" {
		return trimmed, capture, nil
	}

	frame, err := json.Marshal(map[string]any{
		"type":     "response.completed",
		"response": response,
	})
	if err != nil {
		return nil, nil, err
	}
	return frame, capture, nil
}

func (p *ProxyServer) writeWebSocketErrorFrame(ctx context.Context, wsConn wsFrameWriter, statusCode int, body []byte) error {
	frame := buildWSUpstreamErrorFrame(statusCode, http.StatusText(statusCode), body)
	writeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return wsConn.Write(writeCtx, coderws.MessageText, frame)
}

func (p *ProxyServer) writeWSLocalErrorFrame(ctx context.Context, wsConn wsFrameWriter, code string, message string) error {
	frame := buildWSLocalErrorFrame(code, message)
	writeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return wsConn.Write(writeCtx, coderws.MessageText, frame)
}

func buildWSUpstreamErrorFrame(statusCode int, fallbackMessage string, body []byte) []byte {
	message := strings.TrimSpace(fallbackMessage)
	if parsedMessage := extractErrorMessage(body); parsedMessage != "" {
		message = parsedMessage
	}
	if message == "" {
		message = "upstream request failed"
	}

	frame, _ := json.Marshal(map[string]any{
		"type": "error",
		"error": map[string]any{
			"type":    "upstream_error",
			"code":    strings.ToLower(strings.ReplaceAll(http.StatusText(statusCode), " ", "_")),
			"message": message,
		},
	})
	return frame
}

func buildWSLocalErrorFrame(code string, message string) []byte {
	code = strings.TrimSpace(code)
	if code == "" {
		code = "invalid_request_error"
	}
	message = strings.TrimSpace(message)
	if message == "" {
		message = "invalid websocket request"
	}
	frame, _ := json.Marshal(map[string]any{
		"type": "error",
		"error": map[string]any{
			"type":    "invalid_request_error",
			"code":    code,
			"message": message,
		},
	})
	return frame
}

func extractErrorMessage(body []byte) string {
	if len(bytes.TrimSpace(body)) == 0 {
		return ""
	}

	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		return strings.TrimSpace(string(body))
	}

	if errObj, ok := payload["error"].(map[string]any); ok {
		if message, ok := errObj["message"].(string); ok {
			return strings.TrimSpace(message)
		}
	}
	if message, ok := payload["message"].(string); ok {
		return strings.TrimSpace(message)
	}
	return strings.TrimSpace(string(body))
}

func (s *responsesWSBridgeState) ApplyTurnCapture(capture *responsesWSBridgeTurnCapture) {
	if s == nil || capture == nil {
		return
	}
	if strings.TrimSpace(capture.ResponseID) != "" {
		s.LastResponseID = strings.TrimSpace(capture.ResponseID)
	}
	if s.FunctionCallsByCallID == nil {
		s.FunctionCallsByCallID = make(map[string]map[string]any)
	}
	for callID, item := range capture.FunctionCallsByCallID {
		callID = strings.TrimSpace(callID)
		if callID == "" || item == nil {
			continue
		}
		s.FunctionCallsByCallID[callID] = cloneJSONMap(item)
	}
	if capture.ReplayInputExists {
		s.LastReplayInput = cloneRawMessages(capture.ReplayInput)
		s.LastReplayInputExists = true
	}
	if s.store != nil && strings.TrimSpace(s.LastResponseID) != "" {
		s.store.Save(&responsesWSBridgeSnapshot{
			ResponseID:            s.LastResponseID,
			ReplayInput:           cloneRawMessages(s.LastReplayInput),
			ReplayInputExists:     s.LastReplayInputExists,
			FunctionCallsByCallID: cloneFunctionCallsMap(s.FunctionCallsByCallID),
			UpdatedAtUnix:         time.Now().Unix(),
		})
	}
}

func (s *responsesWSBridgeState) LookupFunctionCall(callID string) map[string]any {
	if s == nil || s.FunctionCallsByCallID == nil {
		return nil
	}
	return s.FunctionCallsByCallID[strings.TrimSpace(callID)]
}

func (s *responsesWSBridgeState) HydrateFromStore(responseID string) {
	if s == nil || s.store == nil {
		return
	}
	snapshot := s.store.Get(responseID)
	if snapshot == nil {
		return
	}
	if strings.TrimSpace(snapshot.ResponseID) != "" {
		s.LastResponseID = strings.TrimSpace(snapshot.ResponseID)
	}
	if snapshot.ReplayInputExists {
		s.LastReplayInput = cloneRawMessages(snapshot.ReplayInput)
		s.LastReplayInputExists = true
	}
	if s.FunctionCallsByCallID == nil {
		s.FunctionCallsByCallID = make(map[string]map[string]any)
	}
	for callID, item := range snapshot.FunctionCallsByCallID {
		callID = strings.TrimSpace(callID)
		if callID == "" || item == nil {
			continue
		}
		s.FunctionCallsByCallID[callID] = cloneJSONMap(item)
	}
}

func extractRawInputSequenceFromMap(request map[string]any) ([]json.RawMessage, bool, error) {
	if request == nil {
		return nil, false, nil
	}
	raw, exists := request["input"]
	if !exists {
		return nil, false, nil
	}
	if raw == nil {
		return []json.RawMessage{json.RawMessage("null")}, true, nil
	}
	if input, ok := raw.([]any); ok {
		items := make([]json.RawMessage, 0, len(input))
		for _, item := range input {
			encoded, err := json.Marshal(item)
			if err != nil {
				return nil, true, err
			}
			items = append(items, json.RawMessage(encoded))
		}
		return items, true, nil
	}
	encoded, err := json.Marshal(raw)
	if err != nil {
		return nil, true, err
	}
	return []json.RawMessage{json.RawMessage(encoded)}, true, nil
}

func rawItemsHavePrefix(items []json.RawMessage, prefix []json.RawMessage) bool {
	if len(prefix) == 0 {
		return true
	}
	if len(items) < len(prefix) {
		return false
	}
	for idx := range prefix {
		if !bytes.Equal(normalizeJSONForCompareOrRaw(items[idx]), normalizeJSONForCompareOrRaw(prefix[idx])) {
			return false
		}
	}
	return true
}

func hasResponsesWSTerminalEvent(eventType string) bool {
	switch strings.TrimSpace(eventType) {
	case "response.completed", "response.done", "response.failed", "response.incomplete", "response.cancelled", "response.canceled":
		return true
	default:
		return false
	}
}

func isBridgeCancellation(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func classifyOpenAIPreviousResponseIDKind(id string) string {
	trimmed := strings.TrimSpace(id)
	switch {
	case trimmed == "":
		return "empty"
	case openAIResponseIDPattern.MatchString(trimmed):
		return "response_id"
	case openAIMessageIDPattern.MatchString(strings.ToLower(trimmed)):
		return "message_id"
	default:
		return "unknown"
	}
}

func isOpenAIPreviousResponseIDLikelyMessageID(id string) bool {
	return classifyOpenAIPreviousResponseIDKind(id) == "message_id"
}

func normalizeJSONForCompareOrRaw(raw []byte) []byte {
	trimmed := bytes.TrimSpace(raw)
	var decoded any
	if err := json.Unmarshal(trimmed, &decoded); err != nil {
		return trimmed
	}
	encoded, err := json.Marshal(decoded)
	if err != nil {
		return trimmed
	}
	return encoded
}

func cloneRawMessages(items []json.RawMessage) []json.RawMessage {
	if items == nil {
		return nil
	}
	cloned := make([]json.RawMessage, 0, len(items))
	for _, item := range items {
		buf := make([]byte, len(item))
		copy(buf, item)
		cloned = append(cloned, json.RawMessage(buf))
	}
	return cloned
}

func cloneFunctionCallsMap(src map[string]map[string]any) map[string]map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]map[string]any, len(src))
	for key, value := range src {
		dst[key] = cloneJSONMap(value)
	}
	return dst
}

func newResponsesWSBridgeTurnCapture() *responsesWSBridgeTurnCapture {
	return &responsesWSBridgeTurnCapture{
		FunctionCallsByCallID: make(map[string]map[string]any),
	}
}

func captureResponsesEvent(capture *responsesWSBridgeTurnCapture, payload []byte) {
	if capture == nil || len(bytes.TrimSpace(payload)) == 0 {
		return
	}
	var event map[string]any
	if err := json.Unmarshal(payload, &event); err != nil {
		return
	}
	eventType, _ := event["type"].(string)
	eventType = strings.TrimSpace(eventType)
	if responseID, _ := event["response_id"].(string); strings.TrimSpace(responseID) != "" {
		capture.ResponseID = strings.TrimSpace(responseID)
	}
	if response, ok := event["response"].(map[string]any); ok {
		captureResponseObject(capture, response)
	}
	if capture.ResponseID == "" && hasResponsesWSTerminalEvent(eventType) {
		if id, _ := event["id"].(string); strings.TrimSpace(id) != "" {
			capture.ResponseID = strings.TrimSpace(id)
		}
	}
	if hasResponsesWSTerminalEvent(eventType) {
		capture.TerminalEventType = eventType
	}
	if item, ok := event["item"].(map[string]any); ok {
		captureResponseItem(capture, item)
	}
	if output, ok := event["output"].([]any); ok {
		for _, item := range output {
			itemMap, ok := item.(map[string]any)
			if !ok {
				continue
			}
			captureResponseItem(capture, itemMap)
		}
	}
}

func captureResponseObject(capture *responsesWSBridgeTurnCapture, response map[string]any) {
	if capture == nil || response == nil {
		return
	}
	if id, _ := response["id"].(string); strings.TrimSpace(id) != "" {
		capture.ResponseID = strings.TrimSpace(id)
	}
	rawOutput, ok := response["output"].([]any)
	if !ok {
		return
	}
	for _, item := range rawOutput {
		itemMap, ok := item.(map[string]any)
		if !ok {
			continue
		}
		captureResponseItem(capture, itemMap)
	}
}

func captureResponseItem(capture *responsesWSBridgeTurnCapture, item map[string]any) {
	if capture == nil || item == nil {
		return
	}
	itemType, _ := item["type"].(string)
	switch strings.TrimSpace(itemType) {
	case "function_call", "tool_call":
		callID, _ := item["call_id"].(string)
		callID = strings.TrimSpace(callID)
		if callID == "" {
			if id, _ := item["id"].(string); strings.TrimSpace(id) != "" {
				callID = strings.TrimSpace(id)
				item = cloneJSONMap(item)
				item["call_id"] = callID
			}
		}
		if callID == "" {
			return
		}
		capture.FunctionCallsByCallID[callID] = cloneJSONMap(item)
	}
}

func cloneJSONMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneJSONValue(v)
	}
	return dst
}

func cloneJSONValue(v any) any {
	switch typed := v.(type) {
	case map[string]any:
		return cloneJSONMap(typed)
	case []any:
		dst := make([]any, len(typed))
		for i, item := range typed {
			dst[i] = cloneJSONValue(item)
		}
		return dst
	default:
		return typed
	}
}

func newResponsesWSBridgeStore(path string, maxEntries int) (*responsesWSBridgeStore, error) {
	if maxEntries <= 0 {
		maxEntries = 512
	}
	store := &responsesWSBridgeStore{
		path:       strings.TrimSpace(path),
		maxEntries: maxEntries,
		states:     make(map[string]*responsesWSBridgeSnapshot),
	}
	if store.path == "" {
		return store, nil
	}

	data, err := os.ReadFile(store.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return store, nil
		}
		return nil, err
	}

	var persisted map[string]*responsesWSBridgeSnapshot
	if err := json.Unmarshal(data, &persisted); err != nil {
		return nil, err
	}
	for responseID, snapshot := range persisted {
		responseID = strings.TrimSpace(responseID)
		if responseID == "" || snapshot == nil {
			continue
		}
		store.states[responseID] = cloneBridgeSnapshot(snapshot)
	}
	store.pruneLocked()
	return store, nil
}

func (s *responsesWSBridgeStore) Get(responseID string) *responsesWSBridgeSnapshot {
	if s == nil {
		return nil
	}
	responseID = strings.TrimSpace(responseID)
	if responseID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return cloneBridgeSnapshot(s.states[responseID])
}

func (s *responsesWSBridgeStore) Save(snapshot *responsesWSBridgeSnapshot) {
	if s == nil || snapshot == nil {
		return
	}
	responseID := strings.TrimSpace(snapshot.ResponseID)
	if responseID == "" {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.states[responseID] = cloneBridgeSnapshot(snapshot)
	s.pruneLocked()
	if s.path != "" {
		_ = s.persistLocked()
	}
}

func (s *responsesWSBridgeStore) pruneLocked() {
	if s == nil || s.maxEntries <= 0 || len(s.states) <= s.maxEntries {
		return
	}
	for len(s.states) > s.maxEntries {
		oldestID := ""
		var oldest int64
		for id, snapshot := range s.states {
			ts := int64(0)
			if snapshot != nil {
				ts = snapshot.UpdatedAtUnix
			}
			if oldestID == "" || ts < oldest {
				oldestID = id
				oldest = ts
			}
		}
		if oldestID == "" {
			return
		}
		delete(s.states, oldestID)
	}
}

func (s *responsesWSBridgeStore) persistLocked() error {
	if s == nil || s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s.states, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

func cloneBridgeSnapshot(src *responsesWSBridgeSnapshot) *responsesWSBridgeSnapshot {
	if src == nil {
		return nil
	}
	return &responsesWSBridgeSnapshot{
		ResponseID:            strings.TrimSpace(src.ResponseID),
		ReplayInput:           cloneRawMessages(src.ReplayInput),
		ReplayInputExists:     src.ReplayInputExists,
		FunctionCallsByCallID: cloneFunctionCallsMap(src.FunctionCallsByCallID),
		UpdatedAtUnix:         src.UpdatedAtUnix,
	}
}
