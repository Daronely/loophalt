// Fixture: bare http.ListenAndServe with no handler registrations —
// HDR001 must still fire, reported at the ListenAndServe line.
// (The hardcoded password below is only so the fixture also carries a
// high-severity finding: HDR001 is medium, and the selftest requires
// every vulnerable fixture to exit 1, which needs a critical/high hit.)
package main

import (
	"log"
	"net/http"
)

const password = "s3cr3t-p@ssw0rd-2024" // SEC002

func main() {
	log.Fatal(http.ListenAndServe(":8080", nil)) // HDR001: no headers set
}
