package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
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
	certDir     = flag.String("cert-dir", "", "ACME certificate cache directory (default: <user cache dir>/ruby-certs)")
	localCert   = flag.String("local-cert", "", "optional TLS certificate (PEM) used for localhost / IP access; empty disables")
	localKey    = flag.String("local-key", "", "optional TLS private key matching -local-cert")
	acmeDisable = flag.Bool("no-acme", false, "serve -local-cert only; disables Let's Encrypt (for development machines)")
)

func main() {
	flag.Parse()

	if *quicAddr == "" {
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
	}
	if *acmeDisable && local == nil {
		log.Fatal("-no-acme requires -local-cert and -local-key")
	}

	tcpTLS := manager.TLSConfig()
	tcpTLS.GetCertificate = withFallback(tcpTLS.GetCertificate, local, *acmeDisable)
	tcpTLS.NextProtos = append([]string{acme.ALPNProto}, tcpTLS.NextProtos...) // TLS-ALPN-01

	// Keep the SNI callback and local-cert fallback, but expose the h3 ALPN
	// protocol that QUIC negotiates.
	quicTLS := tcpTLS.Clone()
	quicTLS.NextProtos = []string{http3.NextProtoH3}

	app := logRequests(http.FileServer(http.Dir(".")))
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
// local cert is the last resort.
func withFallback(acmeGet func(*tls.ClientHelloInfo) (*tls.Certificate, error), local *tls.Certificate, acmeOff bool) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if local != nil && (acmeOff || isLocalName(hello.ServerName)) {
			return local, nil
		}
		cert, err := acmeGet(hello)
		if err != nil && local != nil {
			return local, nil
		}
		return cert, err
	}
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
