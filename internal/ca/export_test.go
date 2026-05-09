package ca

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
)

func TestParseFormat(t *testing.T) {
	for _, in := range []string{"pem", "der", "der-base64"} {
		got, err := ParseFormat(in)
		if err != nil {
			t.Errorf("ParseFormat(%q): %v", in, err)
		}
		if string(got) != in {
			t.Errorf("ParseFormat(%q) = %q", in, got)
		}
	}
	if _, err := ParseFormat("PEM"); err == nil {
		t.Error("ParseFormat(\"PEM\"): case-sensitivity should reject")
	}
	if _, err := ParseFormat("base64"); err == nil {
		t.Error("ParseFormat(\"base64\"): want error")
	}
}

func TestExportPEMRoundtrip(t *testing.T) {
	root := mustRoot(t)
	pemBytes, err := Export(root, FormatPEM)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		t.Fatalf("PEM decode: block=%v", block)
	}
	if string(block.Bytes) != string(root.CertDER) {
		t.Error("PEM roundtrip DER mismatch")
	}
}

func TestExportDERRoundtrip(t *testing.T) {
	root := mustRoot(t)
	derBytes, err := Export(root, FormatDER)
	if err != nil {
		t.Fatal(err)
	}
	if string(derBytes) != string(root.CertDER) {
		t.Error("DER export should equal CertDER")
	}
	// Round-trip through x509 to confirm it's valid DER.
	if _, err := x509.ParseCertificate(derBytes); err != nil {
		t.Errorf("DER export not parseable: %v", err)
	}
}

func TestExportDERBase64Roundtrip(t *testing.T) {
	root := mustRoot(t)
	encoded, err := Export(root, FormatDERBase64)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	if string(decoded) != string(root.CertDER) {
		t.Error("DER-Base64 roundtrip mismatch")
	}
}

func TestExportPEMNoStrayWhitespace(t *testing.T) {
	root := mustRoot(t)
	pemBytes, err := Export(root, FormatPEM)
	if err != nil {
		t.Fatal(err)
	}
	s := string(pemBytes)
	if !strings.HasPrefix(s, "-----BEGIN CERTIFICATE-----") {
		t.Error("PEM should start with BEGIN CERTIFICATE")
	}
	if !strings.HasSuffix(s, "-----END CERTIFICATE-----\n") {
		t.Error("PEM should end with END CERTIFICATE + newline")
	}
}

func TestExportRejectsUnknownFormat(t *testing.T) {
	root := mustRoot(t)
	if _, err := Export(root, Format("nope")); err == nil {
		t.Error("Export with unknown format: want error")
	}
}

func TestExportRejectsEmptyRoot(t *testing.T) {
	if _, err := Export(nil, FormatPEM); err == nil {
		t.Error("Export(nil): want error")
	}
	if _, err := Export(&Root{}, FormatPEM); err == nil {
		t.Error("Export(empty Root): want error")
	}
}
