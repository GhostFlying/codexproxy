package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func newMITMProxy(cfg MITMConfig) (*mitmProxy, error) {
	certPath, err := expandConfigPath(cfg.CACertPath)
	if err != nil {
		return nil, fmt.Errorf("expand caCertPath: %w", err)
	}
	keyPath, err := expandConfigPath(cfg.CAKeyPath)
	if err != nil {
		return nil, fmt.Errorf("expand caKeyPath: %w", err)
	}
	if certPath == "" || keyPath == "" {
		return nil, errors.New("caCertPath and caKeyPath are required when mitm.enabled=true")
	}

	org := strings.TrimSpace(cfg.Organization)
	if org == "" {
		org = "codexproxy Local MITM CA"
	}

	caTLSCert, caLeaf, err := loadOrCreateCA(certPath, keyPath, org)
	if err != nil {
		return nil, err
	}

	return &mitmProxy{
		hosts:        append([]string(nil), cfg.Hosts...),
		caCertPath:   certPath,
		caKeyPath:    keyPath,
		caTLSCert:    caTLSCert,
		caLeaf:       caLeaf,
		certCache:    make(map[string]*tls.Certificate),
		organization: org,
	}, nil
}

func expandConfigPath(raw string) (string, error) {
	path := strings.TrimSpace(raw)
	if path == "" {
		return "", nil
	}

	if path == "~" || strings.HasPrefix(path, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if path == "~" {
			path = home
		} else {
			path = filepath.Join(home, strings.TrimPrefix(path, "~/"))
		}
	}

	return filepath.Clean(path), nil
}

func (m *mitmProxy) shouldInterceptHost(host string) bool {
	if m == nil {
		return false
	}
	host = hostWithoutPort(host)
	for _, pattern := range m.hosts {
		if hostMatchesPattern(host, pattern) {
			return true
		}
	}
	return false
}

func loadOrCreateCA(certPath string, keyPath string, organization string) (tls.Certificate, *x509.Certificate, error) {
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	switch {
	case certErr == nil && keyErr == nil:
		return loadCAFromFiles(certPath, keyPath)
	case errors.Is(certErr, os.ErrNotExist) && errors.Is(keyErr, os.ErrNotExist):
		return generateAndPersistCA(certPath, keyPath, organization)
	case certErr != nil && !errors.Is(certErr, os.ErrNotExist):
		return tls.Certificate{}, nil, certErr
	case keyErr != nil && !errors.Is(keyErr, os.ErrNotExist):
		return tls.Certificate{}, nil, keyErr
	default:
		return tls.Certificate{}, nil, errors.New("ca cert/key must either both exist or both be absent")
	}
}

func loadCAFromFiles(certPath string, keyPath string) (tls.Certificate, *x509.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	if len(pair.Certificate) == 0 {
		return tls.Certificate{}, nil, errors.New("ca certificate chain is empty")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pair.Leaf = leaf
	return pair, leaf, nil
}

func generateAndPersistCA(certPath string, keyPath string, organization string) (tls.Certificate, *x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	serialNumber, err := randSerialNumber()
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   "codexproxy Local MITM CA",
			Organization: []string{organization},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
		return tls.Certificate{}, nil, err
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o755); err != nil {
		return tls.Certificate{}, nil, err
	}
	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, nil, err
	}
	return loadCAFromFiles(certPath, keyPath)
}

func randSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	return rand.Int(rand.Reader, limit)
}

func (m *mitmProxy) certificateForHost(host string) (*tls.Certificate, error) {
	if m == nil {
		return nil, errors.New("mitm proxy is not configured")
	}
	host = hostWithoutPort(host)
	if host == "" {
		return nil, errors.New("missing mitm host")
	}

	m.mu.Lock()
	if cached, ok := m.certCache[host]; ok {
		m.mu.Unlock()
		return cached, nil
	}
	m.mu.Unlock()

	leaf, err := m.generateLeafCert(host)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if cached, ok := m.certCache[host]; ok {
		return cached, nil
	}
	m.certCache[host] = leaf
	return leaf, nil
}

func (m *mitmProxy) generateLeafCert(host string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serialNumber, err := randSerialNumber()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{m.organization},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(0, 3, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{host},
	}

	if ip := net.ParseIP(host); ip != nil {
		template.DNSNames = nil
		template.IPAddresses = []net.IP{ip}
	}

	der, err := x509.CreateCertificate(rand.Reader, template, m.caLeaf, key.Public(), m.caTLSCert.PrivateKey)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.caLeaf.Raw})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(append(certPEM, caPEM...), keyPEM)
	if err != nil {
		return nil, err
	}
	pair.Leaf, _ = x509.ParseCertificate(der)
	return &pair, nil
}

func (p *ProxyServer) handleForwardConnect(w http.ResponseWriter, r *http.Request) {
	targetAddr := normalizeConnectAddress(r.Host)
	if targetAddr == "" {
		writeBadRequest(w, errors.New("CONNECT request is missing target host"))
		return
	}

	if p.mitm != nil && p.mitm.shouldInterceptHost(targetAddr) {
		p.debugf("connect mitm target=%s", targetAddr)
		p.handleMITMConnect(w, r, targetAddr)
		return
	}
	p.debugf("connect tunnel target=%s", targetAddr)
	p.handleConnectTunnel(w, r, targetAddr)
}

func (p *ProxyServer) handleConnectTunnel(w http.ResponseWriter, r *http.Request, targetAddr string) {
	upstreamConn, err := (&net.Dialer{Timeout: 30 * time.Second}).DialContext(r.Context(), "tcp", targetAddr)
	if err != nil {
		http.Error(w, fmt.Sprintf("connect upstream: %v", err), http.StatusBadGateway)
		return
	}

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		upstreamConn.Close()
		http.Error(w, "proxy does not support hijacking", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		upstreamConn.Close()
		http.Error(w, fmt.Sprintf("hijack: %v", err), http.StatusInternalServerError)
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		clientConn.Close()
		upstreamConn.Close()
		return
	}

	errc := make(chan error, 2)
	go proxyConnCopy(errc, upstreamConn, clientConn)
	go proxyConnCopy(errc, clientConn, upstreamConn)
	<-errc
	clientConn.Close()
	upstreamConn.Close()
	<-errc
}

func proxyConnCopy(errc chan<- error, dst net.Conn, src net.Conn) {
	_, err := io.Copy(dst, src)
	closeWrite(dst)
	closeRead(src)
	errc <- err
}

func closeWrite(conn net.Conn) {
	type closeWriter interface {
		CloseWrite() error
	}
	if cw, ok := conn.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

func closeRead(conn net.Conn) {
	type closeReader interface {
		CloseRead() error
	}
	if cr, ok := conn.(closeReader); ok {
		_ = cr.CloseRead()
	}
}

func (p *ProxyServer) handleMITMConnect(w http.ResponseWriter, r *http.Request, targetAddr string) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "proxy does not support hijacking", http.StatusInternalServerError)
		return
	}
	clientConn, _, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, fmt.Sprintf("hijack: %v", err), http.StatusInternalServerError)
		return
	}

	if _, err := io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		clientConn.Close()
		return
	}

	leafCert, err := p.mitm.certificateForHost(targetAddr)
	if err != nil {
		clientConn.Close()
		return
	}

	tlsConn := tls.Server(clientConn, &tls.Config{
		Certificates: []tls.Certificate{*leafCert},
		NextProtos:   []string{"http/1.1"},
	})
	if err := tlsConn.Handshake(); err != nil {
		p.debugf("mitm handshake failed target=%s err=%v", targetAddr, err)
		tlsConn.Close()
		return
	}

	listener := &singleConnListener{
		conn:    tlsConn,
		closeCh: make(chan struct{}),
	}
	server := &http.Server{
		Handler: http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
			if req.URL != nil && req.URL.Scheme == "" {
				req.URL.Scheme = "https"
			}
			if req.URL != nil && req.URL.Host == "" {
				req.URL.Host = req.Host
			}
			route, err := p.forwardRouteForRequest(req, true)
			if err != nil {
				writeBadRequest(rw, err)
				return
			}
			p.debugf("mitm request host=%s path=%s route=%s upstream=%s", req.Host, requestPath(req), route.Prefix, routeTargetString(route))
			p.serveWithRoute(rw, req, route)
		}),
		ReadHeaderTimeout: 30 * time.Second,
	}

	err = server.Serve(listener)
	p.debugf("mitm serve closed target=%s err=%v", targetAddr, err)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !strings.Contains(err.Error(), "use of closed network connection") {
		p.debugf("mitm serve target=%s err=%v", targetAddr, err)
	}
}

func normalizeConnectAddress(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(strings.Trim(host, "[]"), "443")
}

type singleConnListener struct {
	conn     net.Conn
	once     sync.Once
	closeCh  chan struct{}
	closeMux sync.Once
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	var conn net.Conn
	l.once.Do(func() {
		conn = l.conn
	})
	if conn != nil {
		return conn, nil
	}
	if l.closeCh == nil {
		l.closeCh = make(chan struct{})
	}
	<-l.closeCh
	return nil, net.ErrClosed
}

func (l *singleConnListener) Close() error {
	l.closeMux.Do(func() {
		if l.closeCh != nil {
			close(l.closeCh)
		}
	})
	if l.conn != nil {
		return l.conn.Close()
	}
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	if l.conn != nil {
		return l.conn.LocalAddr()
	}
	return dummyAddr("codexproxy-mitm")
}

type dummyAddr string

func (d dummyAddr) Network() string { return "tcp" }
func (d dummyAddr) String() string  { return string(d) }
