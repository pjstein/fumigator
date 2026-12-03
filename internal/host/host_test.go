package host

import (
	"path/filepath"
	"testing"

	"github.com/pjstein/fumigator/internal/host/table"
	"github.com/pjstein/fumigator/internal/pack"
)

func TestEMudhraFindsOldPipInPassiveVenv(t *testing.T) {
	p, err := pack.Load(filepath.Join("..", "..", "packs", "emudhra-ca-2026-10"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ version, detector string }{
		{"3.13", "pyenv-pip"},
		{"3.8", "pyenv-pip-old-python"},
	} {
		// Some environments record only the Python minor version.
		f, _ := Evaluate(p, map[string]*Table{
			"python_installs": {Rows: []table.Row{
				{"kind": "venv", "ssl": "unknown", "version": tc.version, "pip": "22.0"},
			}},
		})
		if len(f) != 1 || f[0].Detector != tc.detector {
			t.Errorf("Python %s findings = %v, want %s", tc.version, f, tc.detector)
		}
	}
}
