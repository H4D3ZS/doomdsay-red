// console is the offensive-console service: a multi-tenant REST API over the
// verified-finding VR engine (intel → prove → verify), with Mythologia as the
// brain. Read-only research for any tenant; active proofs require tenant-proven
// ownership. Replaces the defensive pi-sentinel entrypoint.
//
//	BRAIN_BASE_URL=http://127.0.0.1:8080/v1 BRAIN_MODEL=mythologia \
//	ADMIN_KEY=... CONSOLE_PORT=8088 go run ./cmd/console
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/H4D3ZS/doomdsay-red/internal/api"
	"github.com/H4D3ZS/doomdsay-red/internal/brain"
	"github.com/H4D3ZS/doomdsay-red/internal/intel"
	"github.com/H4D3ZS/doomdsay-red/internal/ownership"
	"github.com/H4D3ZS/doomdsay-red/internal/tenant"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func main() {
	port := env("CONSOLE_PORT", "8088")
	srv := api.NewServer(
		tenant.NewStore(),
		ownership.NewRegistry(),
		intel.New(),
		brain.New(brain.ConfigFromEnv()),
		os.Getenv("ADMIN_KEY"),
	)

	httpSrv := &http.Server{
		Addr:              ":" + port,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("[console] offensive VR console on :%s  (brain=%s model=%s, github=%v)",
			port, brain.ConfigFromEnv().BaseURL, brain.ConfigFromEnv().Model, intel.New().HasGitHub())
		if os.Getenv("ADMIN_KEY") == "" {
			log.Printf("[console] WARNING: ADMIN_KEY unset — tenant provisioning disabled")
		}
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[console] serve: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	log.Println("[console] stopped")
}
