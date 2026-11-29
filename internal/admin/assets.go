package admin

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
)

//go:embed all:web/dist
var panelFiles embed.FS

func panelHandler(management http.Handler, listener string) (http.Handler, error) {
	files, err := fs.Sub(panelFiles, "web/dist")
	if err != nil {
		return nil, err
	}
	assets := http.FileServerFS(files)
	if _, err := fs.Stat(files, "index.html"); err != nil {
		assets = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "Admin UI assets are missing. Run make build from the source tree and start build/nebula-tls admin.", http.StatusServiceUnavailable)
		})
	}
	panel := http.NewServeMux()
	panel.HandleFunc("GET /api/listener", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(listener)
	})
	panel.Handle("/api/", management)
	panel.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		assets.ServeHTTP(w, r)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; worker-src 'self'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'none'")
		w.Header().Set("Referrer-Policy", "no-referrer")
		panel.ServeHTTP(w, r)
	}), nil
}
