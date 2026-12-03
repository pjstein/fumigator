package collectors

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsCertificateMatchesCommonName(t *testing.T) {
	der := testCertificate(t, "Example Root CA")
	ctx, err := windows.CertCreateCertificateContext(windows.X509_ASN_ENCODING, &der[0], uint32(len(der)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = windows.CertFreeCertificateContext(ctx) })

	row := windowsCertificateRow(ctx, `CurrentUser\Root`, []string{"Example Root"})
	if row["bad_roots"] != "" {
		t.Fatalf("matched part of subject common name: %q", row["bad_roots"])
	}
	row = windowsCertificateRow(ctx, `CurrentUser\Root`, []string{"Example Root CA"})
	if row["bad_roots"] != "Example Root CA" || !strings.Contains(row["subject"], "CN=Example Root CA") || len(row["thumbprint"]) != 40 {
		t.Fatalf("unexpected certificate row: %v", row)
	}
}
