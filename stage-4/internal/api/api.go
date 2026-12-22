// Package api maps HTTP requests onto the service and its answers back onto HTTP.
package api

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"

	"exposure/internal/dashboard"
	"exposure/internal/fleet"
	"exposure/internal/service"
)

// maxBody bounds a request body; an import of the largest quarter stays far below it.
const maxBody = 256 << 20

// Handler routes every endpoint of the spec.
func Handler(svc *service.Service) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		write(w, fleet.Outcome{Status: http.StatusOK, Body: map[string]string{"status": "ok"}})
	})
	mux.HandleFunc("POST /_test/reset", func(w http.ResponseWriter, r *http.Request) {
		write(w, svc.Reset(body(r)))
	})
	mux.HandleFunc("GET /_test/export", func(w http.ResponseWriter, _ *http.Request) {
		write(w, svc.Export())
	})
	mux.HandleFunc("POST /_test/import", func(w http.ResponseWriter, r *http.Request) {
		write(w, svc.Import(body(r)))
	})

	post := func(pattern, op string) {
		mux.HandleFunc("POST "+pattern, func(w http.ResponseWriter, r *http.Request) {
			key, hasKey := header(r, "Idempotency-Key")
			write(w, svc.Do(service.Post{Op: op, Target: r.PathValue("id"), Path: r.URL.Path,
				Token: bearer(r), Key: key, HasKey: hasKey, Body: body(r)}))
		})
	}
	post("/tokens", fleet.OpTokens)
	post("/releases", fleet.OpReleases)
	post("/advisories", fleet.OpAdvisory)
	post("/advisories/{id}/exploited", fleet.OpExploited)
	post("/deployments/{id}/scans", fleet.OpScans)
	post("/deployments/{id}/changes", fleet.OpChanges)
	post("/plans", fleet.OpPlans)
	post("/yanks", fleet.OpYanks)
	post("/freezes", fleet.OpFreezes)
	post("/advisories/{id}/amendments", fleet.OpAmend)
	post("/advisories/{id}/withdrawal", fleet.OpWithdraw)
	post("/acceptances", fleet.OpAccept)

	get := func(pattern, read string) {
		mux.HandleFunc("GET "+pattern, func(w http.ResponseWriter, r *http.Request) {
			write(w, svc.Read(service.Get{Read: read, Target: r.PathValue("id"), Path: r.URL.Path,
				Token: bearer(r), Query: r.URL.Query()}))
		})
	}
	get("/deployments/{id}", service.ReadDeployment)
	get("/exposures", service.ReadExposures)
	get("/advisories/{id}", service.ReadAdvisory)
	get("/summary", service.ReadSummary)

	dashboard.Register(mux)

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		write(w, fleet.Refusal(http.StatusNotFound, "not_found", "no endpoint "+r.Method+" "+r.URL.Path))
	})
	return mux
}

// bearer returns the token of an `Authorization: Bearer <token>` header, or "" for none.
func bearer(r *http.Request) string {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == r.Header.Get("Authorization") {
		return ""
	}
	return token
}

func header(r *http.Request, name string) (string, bool) {
	values := r.Header.Values(name)
	if len(values) == 0 {
		return "", false
	}
	return values[0], true
}

// body reads the request body; a body too large to read becomes one that fails validation.
func body(r *http.Request) []byte {
	raw, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxBody))
	if err != nil {
		return nil
	}
	return raw
}

func write(w http.ResponseWriter, outcome fleet.Outcome) {
	if outcome.Body == nil {
		w.WriteHeader(outcome.Status)
		return
	}
	raw, err := json.Marshal(outcome.Body)
	if err != nil {
		log.Printf("encode answer: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(outcome.Status)
	w.Write(raw)
}
