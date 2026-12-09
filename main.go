package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// Configuration, all overridable by flags.
var (
	domain      = flag.String("domain", "ruby.run", "apex domain served with Let's Encrypt (subdomains are covered by the same cert)")
	httpAddr    = flag.String("http", ":80", "HTTP listen address: ACME challenges, everything else redirects to HTTPS")
	httpsAddr   = flag.String("https", ":443", "HTTPS (TCP, HTTP/1.1 and HTTP/2) listen address")
	quicAddr    = flag.String("quic", "", "HTTP/3 (UDP/QUIC) listen address (default: same port as -https); empty disables HTTP/3")
	certDir     = flag.String("cert-dir", "", "ACME certificate cache directory (default: <user cache dir>/ruby-certs); also caches the self-signed localhost certificate")
	localCert   = flag.String("local-cert", "", "optional TLS certificate (PEM) used for localhost / IP access (default: a self-signed one is generated)")
	localKey    = flag.String("local-key", "", "optional TLS private key matching -local-cert")
	acmeDisable = flag.Bool("no-acme", false, "serve -local-cert only; disables Let's Encrypt (for development machines)")
)

func main() {
	flag.Parse()

	// -quic "" (an explicitly empty flag) disables HTTP/3. Only an omitted
	// flag defaults to the HTTPS port, which flag.Visit reports as unset.
	quicSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "quic" {
			quicSet = true
		}
	})
	switch {
	case quicSet && *quicAddr == "":
		// Disabled: leave the empty value alone.
	case !quicSet:
		// Default: UDP on the same port as HTTPS, which is what browsers expect.
		_, port, err := net.SplitHostPort(*httpsAddr)
		if err != nil {
			log.Fatalf("bad -https address %q: %v", *httpsAddr, err)
		}
		*quicAddr = ":" + port
	}

	if *certDir == "" {
		if dir, err := os.UserCacheDir(); err == nil {
			*certDir = filepath.Join(dir, "ruby-certs")
		} else {
			*certDir = "ruby-certs"
		}
	}

	manager := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Cache:      autocert.DirCache(*certDir),
		HostPolicy: hostPolicy(*domain),
	}

	var local *tls.Certificate
	if *localCert != "" && *localKey != "" {
		cert, err := tls.LoadX509KeyPair(*localCert, *localKey)
		if err != nil {
			log.Fatalf("load local cert: %v", err)
		}
		local = &cert
	} else if *localCert != "" || *localKey != "" {
		log.Fatal("-local-cert and -local-key must be given together")
	} else {
		// No local certificate supplied: generate (or reload) a self-signed one
		// covering localhost, 127.0.0.1 and ::1, so https://[::1]/ works
		// without Let's Encrypt, which cannot issue for IP literals.
		cert, err := selfSignedCert(*certDir)
		if err != nil {
			log.Fatalf("self-signed cert: %v", err)
		}
		local = cert
	}

	tcpTLS := manager.TLSConfig()
	tcpTLS.GetCertificate = withFallback(tcpTLS.GetCertificate, local, *acmeDisable)
	tcpTLS.NextProtos = append([]string{acme.ALPNProto}, tcpTLS.NextProtos...) // TLS-ALPN-01

	// Keep the SNI callback and local-cert fallback, but expose the h3 ALPN
	// protocol that QUIC negotiates.
	quicTLS := tcpTLS.Clone()
	quicTLS.NextProtos = []string{http3.NextProtoH3}

	mux := http.NewServeMux()
	mux.HandleFunc("/clock", handleClock)
	mux.Handle("/", http.FileServer(http.Dir(".")))

	app := logRequests(mux)
	h3Handler := withAltSvc(app, quicPort(*quicAddr))

	// HTTP handler: ACME HTTP-01 challenges pass through; every other request
	// is permanently redirected to HTTPS on the same host.
	httpHandler := manager.HTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		target := "https://"
		if host := r.Host; host != "" {
			hostname := stripPort(host)
			if ip := net.ParseIP(strings.Trim(hostname, "[]")); ip != nil && ip.To4() == nil {
				hostname = "[" + ip.String() + "]" // bracketed IPv6 literal
			}
			target += hostname
		}
		http.Redirect(w, r, target+r.URL.RequestURI(), http.StatusPermanentRedirect)
	}))

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var wg sync.WaitGroup
	run := func(name string, fn func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := fn(ctx); err != nil {
				log.Printf("%s: %v", name, err)
				stop()
			}
		}()
	}

	run("http", func(ctx context.Context) error {
		return serveTCP(ctx, "http", *httpAddr, httpHandler, nil)
	})
	run("https", func(ctx context.Context) error {
		return serveTCP(ctx, "https", *httpsAddr, h3Handler, tcpTLS)
	})
	if *quicAddr != "" {
		run("http3", func(ctx context.Context) error {
			return serveQUIC(ctx, *quicAddr, h3Handler, quicTLS)
		})
	}

	wg.Wait()
}

// serveTCP listens on the configured port on every local address, IPv4 and
// IPv6, and shuts down gracefully when ctx is cancelled. A nil tlsConfig means
// plaintext HTTP.
func serveTCP(ctx context.Context, name, addr string, handler http.Handler, tlsConfig *tls.Config) error {
	lns, err := listenAll(addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
	}

	proto := "http"
	if tlsConfig != nil {
		proto = "https"
	}
	addrs := make([]net.Addr, 0, len(lns))
	for _, ln := range lns {
		addrs = append(addrs, ln.Addr())
	}
	logListeners(name, proto, addrs)

	errs := make(chan error, len(lns))
	for _, ln := range lns {
		l := ln
		go func() {
			var err error
			if tlsConfig != nil {
				err = srv.ServeTLS(l, "", "")
			} else {
				err = srv.Serve(l)
			}
			if err != nil && err != http.ErrServerClosed {
				errs <- fmt.Errorf("%s: %w", l.Addr(), err)
			}
		}()
	}

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		for _, ln := range lns {
			_ = ln.Close()
		}
		return nil
	case err := <-errs:
		return err
	}
}

// serveQUIC serves HTTP/3 over QUIC on UDP, on every local address, IPv4 and
// IPv6. Each family needs its own socket.
func serveQUIC(ctx context.Context, addr string, handler http.Handler, tlsConfig *tls.Config) error {
	conns, err := listenUDPAll(addr)
	if err != nil {
		return err
	}

	addrs := make([]net.Addr, 0, len(conns))
	for _, c := range conns {
		addrs = append(addrs, c.LocalAddr())
	}
	logListeners("http3", "https", addrs)

	srv := &http3.Server{
		Addr:      addr,
		Handler:   handler,
		TLSConfig: tlsConfig,
	}
	errs := make(chan error, len(conns))
	for _, c := range conns {
		pc := c
		go func() {
			if err := srv.Serve(pc); err != nil && ctx.Err() == nil {
				errs <- fmt.Errorf("%s: %w", pc.LocalAddr(), err)
			}
		}()
	}

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		for _, c := range conns {
			_ = c.Close()
		}
		return nil
	case err := <-errs:
		return err
	}
}

// withAltSvc announces HTTP/3 on every HTTP/1.1 and HTTP/2 response, so browsers
// upgrade to QUIC after their first request. QUIC responses don't advertise
// Alt-Svc for h3, so the header is harmless there too.
func withAltSvc(next http.Handler, port string) http.Handler {
	value := `h3=":` + port + `"; ma=86400`
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Alt-Svc", value)
		next.ServeHTTP(w, r)
	})
}

// quicPort extracts the port from an address like ":443" or "[::1]:443".
func quicPort(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "443"
	}
	return port
}

// listenAll binds the requested port on both IPv4 (0.0.0.0) and IPv6 (::).
// When a bound IPv6 socket is dual-stack it also covers IPv4, so the second
// bind fails with "address already in use"; that is expected and harmless.
func listenAll(addr string) ([]net.Listener, error) {
	addrs, err := wildcardHosts(addr)
	if err != nil {
		return nil, err
	}
	var lns []net.Listener
	var firstErr error
	for _, a := range addrs {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		lns = append(lns, ln)
	}
	if len(lns) == 0 {
		return nil, firstErr
	}
	return lns, nil
}

// listenUDPAll is listenAll for UDP, which has no dual-stack sockets: both
// families are always required unless one is missing on the machine.
func listenUDPAll(addr string) ([]*net.UDPConn, error) {
	addrs, err := wildcardHosts(addr)
	if err != nil {
		return nil, err
	}
	var conns []*net.UDPConn
	var firstErr error
	for _, a := range addrs {
		raddr, err := net.ResolveUDPAddr("udp", a)
		if err != nil {
			return nil, err
		}
		conn, err := net.ListenUDP("udp", raddr)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		conns = append(conns, conn)
	}
	if len(conns) == 0 {
		return nil, firstErr
	}
	return conns, nil
}

// wildcardHosts expands a wildcard listen address into one address per IP family.
func wildcardHosts(addr string) ([]string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		return []string{addr}, nil
	}
	return []string{net.JoinHostPort("0.0.0.0", port), net.JoinHostPort("::", port)}, nil
}

func logListeners(name, proto string, addrs []net.Addr) {
	for _, a := range addrs {
		log.Printf("%-5s listening on %s://%s", name, proto, a)
	}
}

// withFallback serves the local certificate for localhost / IP-address clients
// (ACME cannot issue for those) and for SNI-less handshakes. With ACME
// disabled it is used for everything; otherwise ACME is tried first and the
// local cert is the last resort, but only for local names: presenting a
// self-signed certificate for a public name would just fail validation, so
// there ACME's own error is returned instead.
func withFallback(acmeGet func(*tls.ClientHelloInfo) (*tls.Certificate, error), local *tls.Certificate, acmeOff bool) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if local != nil && (acmeOff || isLocalName(hello.ServerName)) {
			return local, nil
		}
		cert, err := acmeGet(hello)
		if err != nil && local != nil && isLocalName(hello.ServerName) {
			return local, nil
		}
		return cert, err
	}
}

// selfSignedCert returns a certificate for localhost, 127.0.0.1 and ::1,
// loading <dir>/self-signed.{pem,key} when still valid and generating them
// otherwise, so the browser's exception survives restarts. One generation is
// shared per process; callers on every TLS listener use the same cert.
func selfSignedCert(dir string) (*tls.Certificate, error) {
	localCertOnce.Do(func() {
		localCertShared, localCertErr = loadOrCreateSelfSigned(dir)
	})
	return localCertShared, localCertErr
}

var (
	localCertOnce   sync.Once
	localCertShared *tls.Certificate
	localCertErr    error
)

func loadOrCreateSelfSigned(dir string) (*tls.Certificate, error) {
	certPath := filepath.Join(dir, "self-signed.pem")
	keyPath := filepath.Join(dir, "self-signed.key")
	if cert, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		if leaf, err := x509.ParseCertificate(cert.Certificate[0]); err == nil && time.Now().Before(leaf.NotAfter.Add(-24*time.Hour)) {
			return &cert, nil
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{Organization: []string{"ruby.run local"}, CommonName: "localhost"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:                  true,
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
			return nil, err
		}
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	return &cert, nil
}

// hostPolicy only allows the apex and its subdomains: ruby.run and *.ruby.run.
func hostPolicy(apex string) autocert.HostPolicy {
	return func(_ context.Context, host string) error {
		host = strings.ToLower(stripPort(host))
		if host == apex || strings.HasSuffix(host, "."+apex) {
			return nil
		}
		return fmt.Errorf("host %q is not under %s", host, apex)
	}
}

func isLocalName(name string) bool {
	name = strings.ToLower(name)
	return name == "" || name == "localhost" || net.ParseIP(strings.Trim(name, "[]")) != nil
}

func stripPort(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return hostport
}

// logRequests logs method, host and path before delegating.
func logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("%s %s %s%s from %s", r.Method, r.Proto, r.Host, r.URL.RequestURI(), r.RemoteAddr)
		next.ServeHTTP(w, r)
	})
}

// clockPayload is what the browser receives every second: the server's date,
// time and time zone as separate fields, plus one combined display string.
type clockPayload struct {
	Unix     int64  `json:"unix"`     // seconds since the epoch (UTC)
	Date     string `json:"date"`     // YYYY-MM-DD in the server's zone
	Time     string `json:"time"`     // HH:MM:SS in the server's zone
	TimeZone string `json:"timeZone"` // zone name, e.g. "America/Los_Angeles"
	Offset   string `json:"offset"`   // UTC offset, e.g. "UTC-08:00"
}

func newClockPayload(now time.Time) clockPayload {
	_, offset := now.Zone()
	sign := '+'
	if offset < 0 {
		sign = '-'
		offset = -offset
	}
	return clockPayload{
		Unix:     now.Unix(),
		Date:     now.Format("2006-01-02"),
		Time:     now.Format("15:04:05"),
		TimeZone: now.Format("MST"),
		Offset:   fmt.Sprintf("UTC%c%02d:%02d", sign, offset/3600, offset%3600/60),
	}
}

// handleClock streams the server clock over Server-Sent Events, one event per
// second until the client disconnects or the server shuts down.
func handleClock(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no") // proxies such as nginx must not buffer
	w.WriteHeader(http.StatusOK)

	send := func() error {
		body, err := json.Marshal(newClockPayload(time.Now()))
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "event: tick\ndata: %s\n\n", body); err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	// Send the first event immediately so the page doesn't wait a second.
	if err := send(); err != nil {
		return
	}

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if err := send(); err != nil {
				log.Printf("clock stream %s: %v", r.RemoteAddr, err)
				return
			}
		}
	}
}
