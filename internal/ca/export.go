package ca

import (
	"encoding/base64"
	"encoding/pem"
	"fmt"
)

// Format is the wire format for exporting the public root certificate.
type Format string

const (
	// FormatPEM is the default. Linux/macOS trust stores consume PEM via
	// update-ca-certificates / `security add-trusted-cert`.
	FormatPEM Format = "pem"

	// FormatDER is raw binary DER. Windows `certutil -addstore` consumes
	// this format directly.
	FormatDER Format = "der"

	// FormatDERBase64 is base64-encoded DER (no PEM headers). Useful for
	// piping through tools that expect text.
	FormatDERBase64 Format = "der-base64"
)

// ParseFormat decodes a Format from its string label.
func ParseFormat(s string) (Format, error) {
	switch Format(s) {
	case FormatPEM, FormatDER, FormatDERBase64:
		return Format(s), nil
	default:
		return "", fmt.Errorf("ca: unknown format %q (want pem, der, or der-base64)", s)
	}
}

// Export returns the root cert encoded in the requested format.
//
// All three formats are byte-for-byte equivalent in terms of the
// certificate they describe — they differ only in framing.
func Export(root *Root, format Format) ([]byte, error) {
	if root == nil || len(root.CertDER) == 0 {
		return nil, fmt.Errorf("ca: export: empty root")
	}
	switch format {
	case FormatPEM:
		return pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificate, Bytes: root.CertDER}), nil
	case FormatDER:
		out := make([]byte, len(root.CertDER))
		copy(out, root.CertDER)
		return out, nil
	case FormatDERBase64:
		out := make([]byte, base64.StdEncoding.EncodedLen(len(root.CertDER)))
		base64.StdEncoding.Encode(out, root.CertDER)
		return out, nil
	default:
		return nil, fmt.Errorf("ca: export: unknown format %q", format)
	}
}
