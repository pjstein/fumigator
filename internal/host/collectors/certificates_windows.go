package collectors

import (
	"crypto/sha1"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"syscall"
	"unsafe"

	"github.com/pjstein/fumigator/internal/host/table"
	"golang.org/x/sys/windows"
)

type windowsCertificates struct{}

func (windowsCertificates) Name() string { return "windows_certificates" }
func (windowsCertificates) Columns() []string {
	return []string{"store", "subject", "thumbprint", "bad_roots"}
}
func (windowsCertificates) Platforms() []string { return []string{"windows"} }
func (windowsCertificates) Slow() bool          { return false }
func (windowsCertificates) Doc() string {
	return "certificates in the Windows CurrentUser and LocalMachine Root, CA and Disallowed stores, with matching subject names"
}

func (windowsCertificates) Collect(opt table.Options) ([]table.Row, error) {
	var rows []table.Row
	var errs []error
	for _, scope := range []struct {
		name  string
		flags uint32
	}{{"CurrentUser", windows.CERT_SYSTEM_STORE_CURRENT_USER}, {"LocalMachine", windows.CERT_SYSTEM_STORE_LOCAL_MACHINE}} {
		for _, name := range []string{"Root", "CA", "Disallowed"} {
			store := scope.name + `\` + name
			found, err := readWindowsStore(name, store, scope.flags, opt.BadRoots)
			rows = append(rows, found...)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", store, err))
			}
		}
	}
	return rows, errors.Join(errs...)
}

func readWindowsStore(name, store string, flags uint32, bad []string) ([]table.Row, error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	flags |= windows.CERT_STORE_OPEN_EXISTING_FLAG | windows.CERT_STORE_READONLY_FLAG
	handle, err := windows.CertOpenStore(windows.CERT_STORE_PROV_SYSTEM, 0, 0, flags, uintptr(unsafe.Pointer(p)))
	runtime.KeepAlive(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = windows.CertCloseStore(handle, 0) }()

	var rows []table.Row
	var prev *windows.CertContext
	for {
		// Enumeration releases prev, including when it reaches the end of the store.
		ctx, err := windows.CertEnumCertificatesInStore(handle, prev)
		if errors.Is(err, syscall.Errno(windows.CRYPT_E_NOT_FOUND)) || errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			return rows, nil
		}
		if err != nil {
			return rows, err
		}
		prev = ctx
		rows = append(rows, windowsCertificateRow(ctx, store, bad))
	}
}

func windowsCertificateRow(ctx *windows.CertContext, store string, bad []string) table.Row {
	// Use the CryptoAPI's names even for certificates with keys Go would reject.
	var x500NameFormat uint32 = 3 // CERT_X500_NAME_STR
	commonNameOID := []byte("2.5.4.3\x00")
	cn := windowsCertName(ctx, windows.CERT_NAME_ATTR_TYPE, unsafe.Pointer(&commonNameOID[0]))
	der := unsafe.Slice(ctx.EncodedCert, ctx.Length)
	row := table.Row{
		"store":      store,
		"subject":    windowsCertName(ctx, windows.CERT_NAME_RDN_TYPE, unsafe.Pointer(&x500NameFormat)),
		"thumbprint": fmt.Sprintf("%X", sha1.Sum(der)), // Windows certificate UI identifier
		"bad_roots":  "",
	}
	if slices.Contains(bad, cn) {
		row["bad_roots"] = cn
	}
	return row
}

func windowsCertName(ctx *windows.CertContext, kind uint32, param unsafe.Pointer) string {
	n := windows.CertGetNameString(ctx, kind, 0, param, nil, 0)
	if n <= 1 {
		return ""
	}
	buf := make([]uint16, n)
	windows.CertGetNameString(ctx, kind, 0, param, &buf[0], n)
	return windows.UTF16ToString(buf)
}

func init() { table.Register(windowsCertificates{}) }
