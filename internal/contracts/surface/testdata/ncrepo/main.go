// Command culvert is a miniature of the product's management surfaces: the
// uiRoutes and configSurfaces registries, a mux, env reads and a decoded
// config file. The negative controls mutate copies of it.
package main

import (
	"net/http"
	"os"
)

// MethodAny matches every method.
const MethodAny = "*"

type uiRouteMethod struct {
	Method  string
	MinRole string
}

type uiRouteMetadata struct {
	Path    string
	Methods []uiRouteMethod
}

var uiRoutes = []uiRouteMetadata{
	{Path: "/", Methods: []uiRouteMethod{{Method: MethodAny}}},
	{Path: "/api/backups", Methods: []uiRouteMethod{{Method: "GET"}, {Method: "POST"}}},
	{Path: "/api/maintenance-agent", Methods: []uiRouteMethod{{Method: "GET"}}},
	{Path: "/api/settings/log-level", Methods: []uiRouteMethod{{Method: "GET"}, {Method: "PUT"}}},
	{Path: "/api/session-secret", Methods: []uiRouteMethod{{Method: "GET"}}},
}

type configSurfaceRow struct {
	ID   string
	Kind int
}

var configSurfaces = []configSurfaceRow{
	{ID: "rate_limit_rpm"},
}

func routePaths() []string {
	out := make([]string, 0, len(uiRoutes))
	for i := range uiRoutes {
		out = append(out, uiRoutes[i].Path)
	}
	return out
}

func main() {
	if _, err := loadConfig("culvert.yaml"); err != nil {
		os.Exit(1)
	}
	_ = os.Getenv("CULVERT_SESSION_SECRET")
	_ = os.Getenv("CULVERT_KEK")
	_ = os.Getenv("CULVERT_C2_ENFORCE")
	_ = os.Getenv("CULVERT_AUTHBYPASS_DISABLE")
	_ = configSurfaces[0].ID
	mux := http.NewServeMux()
	for _, p := range routePaths() {
		mux.HandleFunc(p, func(http.ResponseWriter, *http.Request) {})
	}
	mux.HandleFunc("/", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/scan", func(http.ResponseWriter, *http.Request) {})
	_ = http.ListenAndServe("127.0.0.1:0", mux)
}
