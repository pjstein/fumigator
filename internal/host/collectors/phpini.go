package collectors

import (
	"bufio"
	"os"
	"regexp"
	"strings"

	"github.com/pjstein/fumigator/internal/host/table"
)

type phpIni struct{}

func (phpIni) Name() string      { return "php_ini" }
func (phpIni) Columns() []string { return []string{"path", "upload_progress_enabled"} }
func (phpIni) Doc() string {
	return "ini files the PHP CLI loads and whether each sets session.upload_progress.enabled"
}
func (phpIni) Platforms() []string { return nil }
func (phpIni) Slow() bool          { return false }

var iniOn = regexp.MustCompile(`^\s*session\.upload_progress\.enabled\s*=\s*(1|On|on|true|True)\b`)

func (phpIni) Collect(_ table.Options) ([]table.Row, error) {
	out, ok := table.Sh("php", "-r", `echo php_ini_loaded_file(), "\n", php_ini_scanned_files();`)
	if !ok {
		return nil, nil
	}
	var rows []table.Row
	seen := map[string]bool{}
	for line := range strings.SplitSeq(out, "\n") {
		// php_ini_scanned_files separates files with a comma and a newline.
		p := strings.TrimSuffix(strings.TrimSpace(line), ",")
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		enabled := "false"
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if iniOn.MatchString(sc.Text()) {
				enabled = "true"
			}
		}
		_ = f.Close() // read-only handle
		if sc.Err() != nil {
			continue
		}
		rows = append(rows, table.Row{"path": p, "upload_progress_enabled": enabled})
	}
	return rows, nil
}

func init() { table.Register(phpIni{}) }
