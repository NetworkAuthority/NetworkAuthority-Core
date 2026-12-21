package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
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
	udp := &dns.Server{Addr: cfg.Listen, Net: "udp", Handler: handler}
	tcp := &dns.Server{Addr: cfg.Listen, Net: "tcp", Handler: handler}

	var stopping atomic.Bool
	errs := make(chan error, 3)
	startDNS := func(name string, server *dns.Server) {
		go func() {
			logger.Printf("starting DNS over %s on %s", name, cfg.Listen)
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
			Handler:           dnsserver.NewHealthHandler(handler),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			logger.Printf("starting health endpoint on %s/healthz", cfg.HealthListen)
			if err := health.ListenAndServe(); err != nil && err != http.ErrServerClosed && !stopping.Load() {
				errs <- err
			}
		}()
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
	if health != nil {
		_ = health.Shutdown(ctx)
	}
}
