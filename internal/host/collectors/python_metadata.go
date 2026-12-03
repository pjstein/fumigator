package collectors

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/pjstein/fumigator/internal/host/table"
)

// A venv found under a source directory is input to the scanner. Read its
// configuration and package metadata without starting its interpreter.
func venvRoot(executable string) string {
	dir := filepath.Dir(executable)
	for _, root := range []string{dir, filepath.Dir(dir)} {
		if st, err := os.Stat(filepath.Join(root, "pyvenv.cfg")); err == nil && st.Mode().IsRegular() {
			return root
		}
	}
	return ""
}

func venvVersion(root string) string {
	var version string
	readPythonMetadata(filepath.Join(root, "pyvenv.cfg"), func(line string) bool {
		key, value, ok := strings.Cut(line, "=")
		if ok && (strings.TrimSpace(key) == "version" || strings.TrimSpace(key) == "version_info") {
			version = table.FirstVersion(value)
		}
		return version == ""
	})
	return version
}

func venvSiteDirs(root, version string) []string {
	if runtime.GOOS == "windows" {
		return []string{filepath.Join(root, "Lib", "site-packages")}
	}
	major, rest, _ := strings.Cut(version, ".")
	minor, _, _ := strings.Cut(rest, ".")
	var dirs []string
	for _, lib := range []string{"lib", "lib64"} {
		if major != "" && minor != "" {
			dirs = append(dirs, filepath.Join(root, lib, "python"+major+"."+minor, "site-packages"))
			continue
		}
		entries, _ := os.ReadDir(filepath.Join(root, lib))
		for _, e := range entries {
			if e.IsDir() && strings.HasPrefix(e.Name(), "python") {
				dirs = append(dirs, filepath.Join(root, lib, e.Name(), "site-packages"))
			}
		}
	}
	return dirs
}

func pythonSiteDirs(py string) []string {
	if root := venvRoot(py); root != "" {
		return venvSiteDirs(root, venvVersion(root))
	}
	// Query an installed interpreter's standard paths without importing any packages
	// from those paths or the working directory.
	out, ok := table.Sh(py, "-I", "-S", "-c", `import site; print(site.getusersitepackages()); print("\n".join(site.getsitepackages()))`)
	if !ok {
		return nil
	}
	var dirs []string
	for path := range strings.SplitSeq(out, "\n") {
		if path = strings.TrimSpace(path); filepath.IsAbs(path) {
			dirs = append(dirs, path)
		}
	}
	return dirs
}

func readPythonPackages(row table.Row, siteDirs []string) {
	for _, site := range siteDirs {
		entries, _ := os.ReadDir(site)
		for _, entry := range entries {
			name := strings.ToLower(entry.Name())
			pkg, _, _ := strings.Cut(strings.TrimSuffix(name, ".egg-info"), "-")
			if (pkg != "certifi" && pkg != "pip" && pkg != "grpcio") || row[pkg] != "" {
				continue
			}
			path := filepath.Join(site, entry.Name())
			switch {
			case entry.IsDir() && strings.HasSuffix(name, ".dist-info"):
				path = filepath.Join(path, "METADATA")
			case strings.HasSuffix(name, ".egg-info"):
				if entry.IsDir() {
					path = filepath.Join(path, "PKG-INFO")
				}
			default:
				continue
			}
			readPythonMetadata(path, func(line string) bool {
				if v, found := strings.CutPrefix(line, "Version:"); found {
					row[pkg] = table.FirstVersion(v)
					return false
				}
				return line != ""
			})
		}
	}
}

func readPythonMetadata(path string, visit func(string) bool) {
	if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	// Version fields are at the start of the metadata. Bound reads of source files.
	lines := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for lines.Scan() {
		if !visit(lines.Text()) {
			return
		}
	}
}
