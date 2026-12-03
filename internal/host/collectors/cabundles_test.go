package collectors

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func testCertificate(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(86400, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestPEMBundleMatchesCertificateSubject(t *testing.T) {
	der := testCertificate(t, "Example Root CA")
	bundle := append([]byte("# Unrelated Root CA\n"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	got := pemRootNames(bundle, []string{"Unrelated Root CA", "Example Root", "Example Root CA"})
	if !slices.Equal(got, []string{"Example Root CA"}) {
		t.Fatalf("matched certificate names = %q", got)
	}
}

func TestPEMBundleMatchesOpenSSLTrustedCertificate(t *testing.T) {
	der := testCertificate(t, "Example Root CA")
	// An X509_CERT_AUX sequence containing the TLS server authentication OID.
	aux, err := asn1.Marshal(struct{ Trust []asn1.ObjectIdentifier }{
		Trust: []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle := pem.EncodeToMemory(&pem.Block{Type: "TRUSTED CERTIFICATE", Bytes: append(der, aux...)})
	got := pemRootNames(bundle, []string{"Example Root CA"})
	if !slices.Equal(got, []string{"Example Root CA"}) {
		t.Fatalf("matched certificate names = %q", got)
	}
}

func TestGitCABundle(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is required to read Git configuration")
	}
	t.Setenv("GIT_CONFIG_COUNT", "0")
	t.Setenv("GIT_SSL_CAINFO", "")
	if err := os.Unsetenv("GIT_SSL_CAINFO"); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	t.Chdir(root)
	configured := filepath.ToSlash(filepath.Join(root, "configured bundle.pem"))
	override := filepath.ToSlash(filepath.Join(root, "environment bundle.pem"))
	cases := []struct {
		name, backend, override string
		useCAInfo               bool
		wantPath, wantOwner     string
	}{
		{name: "OpenSSL", backend: "openssl", wantPath: configured, wantOwner: "git:http.sslCAInfo"},
		{name: "environment override", backend: "openssl", override: override, wantPath: override, wantOwner: "env:GIT_SSL_CAINFO"},
		{name: "Schannel system store", backend: "schannel", override: override},
		{name: "Schannel with CA file enabled", backend: "schannel", useCAInfo: true, wantPath: configured, wantOwner: "git:http.sslCAInfo"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conf := filepath.Join(t.TempDir(), "gitconfig")
			data := fmt.Sprintf("[http]\nsslBackend = %s\nsslCAInfo = %q\nschannelUseSSLCAInfo = %t\n", tc.backend, configured, tc.useCAInfo)
			if err := os.WriteFile(conf, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("GIT_CONFIG", conf)
			if tc.override != "" {
				t.Setenv("GIT_SSL_CAINFO", tc.override)
			}
			path, owner := gitCABundle()
			if path != tc.wantPath || owner != tc.wantOwner {
				t.Fatalf("gitCABundle() = (%q, %q), want (%q, %q)", path, owner, tc.wantPath, tc.wantOwner)
			}
		})
	}
}
