package collectors

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestProjectVirtualenvReadsMetadata(t *testing.T) {
	root := t.TempDir()
	py := filepath.Join(root, "bin", "python")
	site := filepath.Join(root, "lib", "python3.13", "site-packages")
	if runtime.GOOS == "windows" {
		py = filepath.Join(root, "Scripts", "python.exe")
		site = filepath.Join(root, "Lib", "site-packages")
	}
	files := map[string]string{
		py:                                "fixture with no runnable interpreter",
		filepath.Join(root, "pyvenv.cfg"): "version_info = 3.13.4\n",
		filepath.Join(site, "certifi-2025.1.1.dist-info", "METADATA"): "Name: certifi\nVersion: 2025.1.1\n\n",
		filepath.Join(site, "pip-25.1.1.dist-info", "METADATA"):       "Name: pip\nVersion: 25.1.1\n\n",
		filepath.Join(site, "grpcio-1.71.0.egg-info", "PKG-INFO"):     "Name: grpcio\nVersion: 1.71.0\n\n",
	}
	for path, content := range files {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	row := pyInfo("venv", "example", py)
	expected := map[string]string{
		"version": "3.13.4",
		"ssl":     "unknown",
		"certifi": "2025.1.1",
		"pip":     "25.1.1",
		"grpcio":  "1.71.0",
	}
	for k, want := range expected {
		if row[k] != want {
			t.Errorf("%s = %q, want %q", k, row[k], want)
		}
	}
	if got := pythonToolVersion(py); got != row["version"] {
		t.Errorf("PATH interpreter version = %q, want %q", got, row["version"])
	}
}
