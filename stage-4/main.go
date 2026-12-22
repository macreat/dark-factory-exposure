// Command exposure serves the Exposure API (stage 4) on $PORT, keeping its state in $DATA_DIR.
package main

import (
	"log"
	"net/http"
	"os"
	"runtime/debug"
	"time"

	"exposure/internal/api"
	"exposure/internal/fleet"
	"exposure/internal/service"
)

// memoryLimit keeps the heap well inside the 3 GiB the service runs in (spec §2); below it, the
// collector runs only when the heap has grown fourfold, which spares an import of the largest
// quarter much of its collecting.
const memoryLimit = 2 << 30

func main() {
	debug.SetMemoryLimit(memoryLimit)
	debug.SetGCPercent(400)
	port := env("PORT", "8080")
	dir := env("DATA_DIR", "/data")
	svc, err := service.Open(dir, planner(os.Getenv("EXPOSURE_POLICY")))
	if err != nil {
		log.Fatalf("open state in %s: %v", dir, err)
	}
	server := &http.Server{
		Addr:              ":" + port,
		Handler:           api.Handler(svc),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("exposure listening on :%s", port)
	log.Fatal(server.ListenAndServe())
}

// planner picks the plan policy; "starting" is spec §14's, kept to measure the default against.
func planner(name string) fleet.Planner {
	if name == "starting" {
		return fleet.StartingPolicy
	}
	return fleet.RiskPolicy
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}
