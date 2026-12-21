package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/config"
	"github.com/NetworkAuthority/NetworkAuthority-Core/internal/dnsserver"
	"github.com/miekg/dns"
)

func main() {
	configPath := flag.String("config", "config.json", "path to JSON configuration file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}

	logger := log.New(os.Stdout, "networkauthority: ", log.LstdFlags|log.LUTC)
	handler := dnsserver.NewHandler(cfg, logger)
	var reloadMu sync.Mutex
	reloadConfig := func() error {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		next, err := config.Load(*configPath)
		if err != nil {
			return err
		}
		if next.Listen != cfg.Listen || next.HealthListen != cfg.HealthListen ||
			next.DoHListen != cfg.DoHListen || next.DoTListen != cfg.DoTListen ||
			next.TLSCertFile != cfg.TLSCertFile || next.TLSKeyFile != cfg.TLSKeyFile {
			return fmt.Errorf("listener or TLS settings changed; restart the process to apply them")
		}
		return handler.UpdateConfig(next)
	}
	udp := &dns.Server{Addr: cfg.Listen, Net: "udp", Handler: handler}
	tcp := &dns.Server{Addr: cfg.Listen, Net: "tcp", Handler: handler}

	var stopping atomic.Bool
	errs := make(chan error, 5)
	startDNS := func(name string, server *dns.Server) {
		go func() {
			logger.Printf("starting DNS over %s on %s", name, server.Addr)
			if err := server.ListenAndServe(); err != nil && !stopping.Load() {
				errs <- err
			}
		}()
	}
	startDNS("UDP", udp)
	startDNS("TCP", tcp)

	var health *http.Server
	if cfg.HealthListen != "" {
		health = &http.Server{
			Addr:              cfg.HealthListen,
			Handler:           dnsserver.NewHealthHandler(handler, reloadConfig),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			logger.Printf("starting health endpoint on %s/healthz", cfg.HealthListen)
			if err := health.ListenAndServe(); err != nil && err != http.ErrServerClosed && !stopping.Load() {
				errs <- err
			}
		}()
	}

	var dot *dns.Server
	var doh *http.Server
	if cfg.DoHListen != "" || cfg.DoTListen != "" {
		certificate, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			log.Fatalf("load TLS certificate: %v", err)
		}
		tlsConfig := &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{certificate},
		}
		if cfg.DoTListen != "" {
			dot = &dns.Server{Addr: cfg.DoTListen, Net: "tcp-tls", Handler: handler, TLSConfig: tlsConfig.Clone()}
			startDNS("DoT", dot)
		}
		if cfg.DoHListen != "" {
			doh = &http.Server{
				Addr: cfg.DoHListen, Handler: dnsserver.NewDoHHandler(handler),
				TLSConfig: tlsConfig.Clone(), ReadHeaderTimeout: 5 * time.Second,
			}
			go func() {
				logger.Printf("starting DNS-over-HTTPS on %s", cfg.DoHListen)
				if err := doh.ListenAndServeTLS("", ""); err != nil && err != http.ErrServerClosed && !stopping.Load() {
					errs <- err
				}
			}()
		}
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	select {
	case sig := <-signals:
		logger.Printf("received %s; shutting down", sig)
	case err := <-errs:
		logger.Printf("server failed: %v", err)
	}
	stopping.Store(true)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = udp.ShutdownContext(ctx)
	_ = tcp.ShutdownContext(ctx)
	if dot != nil {
		_ = dot.ShutdownContext(ctx)
	}
	if doh != nil {
		_ = doh.Shutdown(ctx)
	}
	if health != nil {
		_ = health.Shutdown(ctx)
	}
}
