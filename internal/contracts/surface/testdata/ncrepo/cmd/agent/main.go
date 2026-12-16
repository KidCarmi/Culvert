// Command culvert-maint is a miniature of the maintenance agent.
package main

import (
	"flag"
	"net/http"
	"os"

	"culvert-maint/config"
)

func main() {
	path := flag.String("config", "/etc/culvert-maint/config.toml", "config file")
	flag.Parse()
	b, err := os.ReadFile(*path)
	if err != nil {
		os.Exit(1)
	}
	if _, err := config.Load(string(b)); err != nil {
		os.Exit(1)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/rollbacks", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("POST /v1/backups", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("GET /v1/backups", func(http.ResponseWriter, *http.Request) {})
	_ = http.ListenAndServe("127.0.0.1:0", mux)
}
