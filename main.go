package main

import (
	"log"
	"net/http"
)

func main() {
	// Serve all files in the current directory; index.html is the default.
	fs := http.FileServer(http.Dir("."))
	http.Handle("/", fs)

	addr := ":8080"
	log.Printf("Server listening on http://localhost%s", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatalf("Server error: %v", err)
	}
}
