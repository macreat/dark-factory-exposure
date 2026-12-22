// Command exposure serves the Exposure API (stage 4) on $PORT, keeping its state in $DATA_DIR.
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"exposure/internal/api"
	"exposure/internal/fleet"
	"exposure/internal/service"
)

func main() {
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
