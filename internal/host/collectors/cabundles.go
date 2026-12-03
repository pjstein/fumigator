package collectors

import (
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/pjstein/fumigator/internal/host/table"
)

// caBundles: every trust-store file a client on this machine might read, and which of the
// pack's bad root names it still lists. owner says who ships the file, which decides the fix:
//
//	apple, brew, distro, nix        the OS or package manager bundle
//	certifi:<interpreter kind>      a Python certifi package (fixed by the python_installs checks)
//	pip-vendor                      pip's private certifi copy (fixed by upgrading pip)
//	gcloud, aws-cli                 SDK-bundled bundles; gcloud:unused when custom_ca_certs_file
//	                                points elsewhere, gcloud:custom for that file
//	app:<name>                      a file inside an .app bundle (fixed by updating the app)
//	conda:<env>                     a conda environment's ssl/ bundle
//	env:<variable>                  a bundle selected by a Windows environment variable
//	git:http.sslCAInfo               a CA bundle selected by Git for Windows
type caBundles struct{}

func (caBundles) Name() string      { return "ca_bundles" }
func (caBundles) Columns() []string { return []string{"path", "owner", "bad_roots"} }
func (caBundles) Doc() string {
	return "CA bundle files (system, Homebrew, nix, certifi, gcloud, AWS CLI, conda envs, .app bundles, Windows TLS overrides) and matching certificate subject names"
}
func (caBundles) Platforms() []string { return nil }
func (caBundles) Slow() bool          { return true }

var bundleNames = map[string]bool{"cacert.pem": true, "ca-bundle.crt": true, "ca-certificates.crt": true, "cert.pem": true}

func (caBundles) Collect(opt table.Options) ([]table.Row, error) {
	home := table.Home()
	cands := map[string]string{
		"/etc/ssl/cert.pem":                                         "apple",
		"/opt/homebrew/etc/ca-certificates/cert.pem":                "brew",
		"/usr/local/etc/ca-certificates/cert.pem":                   "brew",
		"/etc/ssl/certs/ca-certificates.crt":                        "distro",
		"/nix/var/nix/profiles/default/etc/ssl/certs/ca-bundle.crt": "nix",
		"/usr/local/aws-cli/awscli/botocore/cacert.pem":             "aws-cli",
	}
	python, _ := exec.LookPath("python3")
	if runtime.GOOS == "windows" {
		clear(cands)
		python = windowsPythonOnPath()
	}
	// nix: ssl-cert-file in nix.conf overrides the profile's cacert for the daemon and CLI
	if b, err := os.ReadFile("/etc/nix/nix.conf"); err == nil {
		for l := range strings.SplitSeq(string(b), "\n") {
			if k, v, ok := strings.Cut(l, "="); ok && strings.TrimSpace(k) == "ssl-cert-file" {
				if f := strings.TrimSpace(v); table.Exists(f) {
					cands["/nix/var/nix/profiles/default/etc/ssl/certs/ca-bundle.crt"] = "nix:unused"
					cands[f] = "nix:custom"
				}
			}
		}
	}
	if python != "" {
		for _, site := range pythonSiteDirs(python) {
			cands[filepath.Join(site, "certifi", "cacert.pem")] = "certifi:python3"
		}
	}
	if root, ok := table.Sh("gcloud", "info", "--format=value(installation.sdk_root)"); ok && root != "" {
		// with core/custom_ca_certs_file set, gcloud reads that file instead of its bundles
		owner := "gcloud"
		// gcloud prints "Your active configuration is: [x]" on stderr before the value
		custom, ok := table.Sh("gcloud", "config", "get", "core/custom_ca_certs_file")
		if lines := strings.Split(custom, "\n"); ok && len(lines) > 0 {
			custom = strings.TrimSpace(lines[len(lines)-1])
		}
		if ok && custom != "" && custom != "(unset)" && table.Exists(custom) {
			owner = "gcloud:unused"
			cands[custom] = "gcloud:custom"
		}
		for _, rel := range []string{"lib/third_party/certifi/cacert.pem", "lib/third_party/botocore/cacert.pem", "platform/bq/third_party/certifi/cacert.pem", "platform/gsutil/third_party/certifi/certifi/cacert.pem"} {
			cands[filepath.Join(root, rel)] = owner
		}
	}
	// bundles inside .app packages and conda envs: walk, depth-limited, skipping caches and tests
	walk := func(root, owner string, maxDepth int) {
		if !table.Exists(root) {
			return
		}
		base := strings.Count(filepath.ToSlash(root), "/")
		// the callback never returns an error, so WalkDir cannot either
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil //nolint:nilerr // an unreadable entry is skipped, not fatal
			}
			if d.IsDir() {
				n := d.Name()
				if strings.Count(filepath.ToSlash(p), "/")-base > maxDepth || n == "pkgs" || n == "node_modules" || n == "test" || n == "tests" || n == "testdata" || n == "_vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if bundleNames[d.Name()] {
				o := owner
				switch owner {
				case "app":
					if i := strings.Index(p, ".app/"); i > 0 {
						o = "app:" + strings.TrimSuffix(filepath.Base(p[:i+4]), ".app")
					}
				case "conda":
					rel, _ := filepath.Rel(root, p)
					rel = filepath.ToSlash(rel)
					env := "base"
					if strings.HasPrefix(rel, "envs/") {
						env = strings.Split(rel, "/")[1]
					}
					o = "conda:" + env
				}
				cands[p] = o
			}
			return nil
		})
	}
	walk("/Applications", "app", 7)
	walk(filepath.Join(home, "Applications"), "app", 7)
	for _, base := range []string{"miniconda3", "anaconda3", "miniforge3", "mambaforge"} {
		walk(filepath.Join(home, base), "conda", 7)
	}
	if runtime.GOOS == "windows" {
		for _, p := range registeredWindowsPythons() {
			cands[filepath.Join(filepath.Dir(p.py), "Lib", "site-packages", "certifi", "cacert.pem")] = "certifi:pythonorg"
		}
		for _, key := range []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "PIP_CERT", "NODE_EXTRA_CA_CERTS"} {
			if path := os.Getenv(key); path != "" {
				cands[path] = "env:" + key
			}
		}
		if path, owner := gitCABundle(); path != "" {
			cands[path] = owner
		}
	}
	var rows []table.Row
	for p, owner := range cands {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		rows = append(rows, table.Row{"path": p, "owner": owner, "bad_roots": strings.Join(pemRootNames(b, opt.BadRoots), ";")})
	}
	return rows, nil
}

func gitCABundle() (path, owner string) {
	git, err := exec.LookPath("git")
	if err != nil {
		return "", ""
	}
	backend, _ := table.Sh(git, "config", "--get", "http.sslBackend")
	if strings.EqualFold(backend, "schannel") {
		useCAInfo, _ := table.Sh(git, "config", "--type=bool", "--get", "http.schannelUseSSLCAInfo")
		if useCAInfo != "true" {
			return "", ""
		}
	}
	if path, ok := os.LookupEnv("GIT_SSL_CAINFO"); ok {
		return path, "env:GIT_SSL_CAINFO"
	}
	if path, ok := table.Sh(git, "config", "--type=path", "--get", "http.sslCAInfo"); ok {
		return path, "git:http.sslCAInfo"
	}
	return "", ""
}

// Certificate subjects may be present only in the base64 data, even for system bundles.
func pemRootNames(data []byte, bad []string) []string {
	if len(bad) == 0 {
		return nil
	}
	subjects := map[string]bool{}
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		der := block.Bytes
		switch block.Type {
		case "CERTIFICATE":
		case "TRUSTED CERTIFICATE":
			// OpenSSL writes an X.509 certificate followed by auxiliary trust data.
			var certificate asn1.RawValue
			if _, err := asn1.Unmarshal(der, &certificate); err != nil {
				continue
			}
			der = certificate.FullBytes
		default:
			continue
		}
		if cert, err := x509.ParseCertificate(der); err == nil {
			subjects[cert.Subject.CommonName] = true
		}
	}
	var hits []string
	for _, name := range bad {
		if subjects[name] {
			hits = append(hits, name)
		}
	}
	return hits
}

func init() { table.Register(caBundles{}) }
