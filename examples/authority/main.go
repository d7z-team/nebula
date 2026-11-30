// Command authority mounts a node-facing signing workspace in an HTTPS application.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"

	"gopkg.d7z.net/waysplice/pki/authority"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() (result error) {
	dir, err := os.MkdirTemp("", "waysplice-authority-*")
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, os.RemoveAll(dir)) }()
	workspace, err := authority.Open(dir)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, workspace.Close()) }()
	mux := http.NewServeMux()
	mux.Handle("/issuer/", http.StripPrefix("/issuer", workspace.CertificateHandler()))
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	resp, err := server.Client().Post(server.URL+"/issuer/v1/challenge", "application/json", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("challenge: %s", resp.Status)
	}
	var challenge string
	if err = json.NewDecoder(resp.Body).Decode(&challenge); err != nil {
		return err
	}
	fmt.Printf("received a %d-character renewal challenge over HTTPS\n", len(challenge))
	return nil
}
