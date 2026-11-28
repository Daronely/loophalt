// Fixture: clean Go — the scanner must report ZERO findings here.
package main

import (
	"crypto/aes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"html/template"
	"io"
	"math/big"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var db *sql.DB

func getUser(id string) {
	db.Query("SELECT * FROM users WHERE id = $1", id) // parameterized
}

func handle(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id") // tainted but safely parameterized
	db.QueryRow("SELECT * FROM t WHERE id = $1", id)
}

func runIt() {
	exec.Command("/usr/bin/ls", "-la").Run() // direct binary, no shell
}

func strongCrypto(key []byte) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return
	}
	_ = block
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil { // random IV
		return
	}
}

func makeToken() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return ""
	}
	return n.String()
}

func secureClient() {
	tr := &http.Transport{}
	_ = tr
	_ = http.DefaultClient
}

// --- 2026 expansion: safe counterparts (must stay silent) ---
var dateRe = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`) // REDOS001-safe

func modernTLSClient() {
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}} // TLS002-safe
	_ = tr
}

func rootCAsClient(pool *x509.CertPool) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}} // TLS004-safe
	_ = tr
}

func renderStatic() {
	// XSS005-safe: static literals keep escaping bypass off the table
	out := template.HTML("<b>hello</b>")
	_ = out
	_ = template.HTML(`<i>fixed markup</i>`)
}

func uploadDocSafe(w http.ResponseWriter, r *http.Request) {
	file, header, err := r.FormFile("doc")
	if err != nil {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	defer file.Close()
	ext := strings.ToLower(filepath.Ext(header.Filename))
	allowedExtensions := map[string]bool{".jpg": true, ".png": true}
	if !allowedExtensions[ext] {
		http.Error(w, "type not allowed", http.StatusBadRequest)
		return
	}
	sniff := make([]byte, 512)
	if _, err := file.Read(sniff); err != nil {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	ct := http.DetectContentType(sniff)
	if ct != "image/jpeg" && ct != "image/png" {
		http.Error(w, "type not allowed", http.StatusBadRequest)
		return
	}
	name := make([]byte, 16)
	if _, err := rand.Read(name); err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	dst := "/srv/uploads/" + hex.EncodeToString(name) + ".bin"
	out, err := os.Create(dst)
	if err != nil {
		http.Error(w, "error", http.StatusInternalServerError)
		return
	}
	defer out.Close()
	io.Copy(out, file)
}

