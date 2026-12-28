package main

import (
	"log"
	"net/http"
	"net/http/httptest"
)

// serveTLS answers like port 80, with a self-signed certificate.
func serveTLS(addr string) {
	s := httptest.NewUnstartedServer(nil)
	s.StartTLS() // only for its certificate
	srv := &http.Server{Addr: addr, TLSConfig: s.TLS}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
