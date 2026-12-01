// Fixture: clean Go — text/template rendering plain text with no HTTP
// surface must produce ZERO findings (XSS005 must stay silent: the
// templates are executed into a buffer / a file, never into an
// http.ResponseWriter).
package main

import (
	"bytes"
	"os"
	"text/template"
)

var emailTmpl = template.Must(template.New("email").Parse("Hello {{.Name}},\nYour code is {{.Code}}.\n"))

type emailData struct {
	Name string
	Code string
}

func renderEmail(d emailData) (string, error) {
	var buf bytes.Buffer
	if err := emailTmpl.Execute(&buf, d); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func writeConfig(path string, d emailData) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return emailTmpl.ExecuteTemplate(f, "email", d)
}
