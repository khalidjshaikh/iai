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

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

// Configuration, all overridable by flags.
var (
	domain      = flag.String("domain", "ruby.run", "apex domain served with Let's Encrypt (subdomains are covered by the same cert)")
	httpAddr    = flag.String("http", ":80", "HTTP listen address: ACME challenges, everything else redirects to HTTPS")
	httpsAddr   = flag.String("https", ":443", "HTTPS listen address")
	certDir     = flag.String("cert-dir", "", "ACME certificate cache directory (default: <user cache dir>/ruby-certs)")
	localCert   = flag.String("local-cert", "", "optional TLS certificate (PEM) used for localhost / IP access; empty disables")
	localKey    = flag.String("local-key", "", "optional TLS private key matching -local-cert")
	acmeDisable = flag.Bool("no-acme", false, "serve -local-cert only; disables Let's Encrypt (for development machines)")
)

func main() {
	flag.Parse()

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

	tlsConfig := manager.TLSConfig()
	tlsConfig.GetCertificate = withFallback(tlsConfig.GetCertificate, local, *acmeDisable)
	tlsConfig.NextProtos = append([]string{acme.ALPNProto}, tlsConfig.NextProtos...) // TLS-ALPN-01

	app := logRequests(http.FileServer(http.Dir(".")))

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

	servers := []*server{
		{name: "http", addr: *httpAddr, handler: httpHandler},
		{name: "https", addr: *httpsAddr, handler: app, tls: tlsConfig},
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.run(ctx); err != nil {
				log.Printf("%s: %v", s.name, err)
				stop()
			}
		}()
	}
	wg.Wait()
}

type server struct {
	name    string
	addr    string
	handler http.Handler
	tls     *tls.Config
}

// run listens on the configured port on every local address, IPv4 and IPv6,
// and shuts down gracefully when ctx is cancelled.
func (s *server) run(ctx context.Context) error {
	lns, err := listenAll(s.addr)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              s.addr,
		Handler:           s.handler,
		TLSConfig:         s.tls,
		ReadHeaderTimeout: 10 * time.Second,
	}

	proto := "http"
	if s.tls != nil {
		proto = "https"
	}
	for _, ln := range lns {
		log.Printf("%-5s listening on %s://%s", s.name, proto, ln.Addr())
	}
	if len(lns) == 1 && isWildcard(s.addr) {
		log.Printf("%-5s serving both IPv4 and IPv6 (dual-stack socket %s)", s.name, lns[0].Addr())
	}

	errs := make(chan error, len(lns))
	for _, ln := range lns {
		l := ln
		go func() {
			var err error
			if s.tls != nil {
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

// listenAll binds the requested port on both IPv4 (0.0.0.0) and IPv6 (::).
// When a bound IPv6 socket is dual-stack it also covers IPv4, so the second
// bind fails with "address already in use"; that is expected and harmless.
func listenAll(addr string) ([]net.Listener, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, err
		}
		return []net.Listener{ln}, nil
	}

	var lns []net.Listener
	var firstErr error
	for _, h := range []string{"0.0.0.0", "::"} {
		ln, err := net.Listen("tcp", net.JoinHostPort(h, port))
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

// isWildcard reports whether addr binds every interface ("" / 0.0.0.0 / ::).
func isWildcard(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	return host == "" || host == "0.0.0.0" || host == "::"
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
		log.Printf("%s %s%s from %s", r.Method, r.Host, r.URL.RequestURI(), r.RemoteAddr)
		next.ServeHTTP(w, r)
	})
}
