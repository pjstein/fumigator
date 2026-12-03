package collectors

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/pjstein/fumigator/internal/host/table"
)

// pythonInstalls: every interpreter that can carry its own certifi, with the certifi and pip
// versions it would use. kind says who manages it, which decides the fix:
//
//	pyenv, pythonorg, uv, apple   interpreters: pip is upgradable in place (except Apple's)
//	brew                           PEP 668: upgrade the formula
//	conda                          conda update -n <name>
//	venv                           a project venv under the source roots: pip in place
//	uv-tool, pipx                  tool environments: uv tool upgrade / pipx upgrade <name>
type pythonInstalls struct{}

func (pythonInstalls) Name() string { return "python_installs" }
func (pythonInstalls) Columns() []string {
	return []string{"kind", "name", "path", "version", "ssl", "certifi", "pip", "grpcio"}
}
func (pythonInstalls) Doc() string {
	return "Python interpreters (pyenv, Homebrew, python.org, uv, Apple, conda base and envs) and virtualenvs (project venvs, uv tool envs, pipx venvs) with their certifi, pip and grpcio versions"
}
func (pythonInstalls) Platforms() []string { return nil }
func (pythonInstalls) Slow() bool          { return true }

type pythonTarget struct{ kind, name, py string }

func pyInfo(kind, name, py string) table.Row {
	row := table.Row{"kind": kind, "name": name, "path": py, "version": "", "ssl": "unknown", "certifi": "", "pip": "", "grpcio": ""}
	root := venvRoot(py)
	if root == "" && (kind == "venv" || kind == "uv-tool" || kind == "pipx") {
		// A missing pyvenv.cfg must not make a discovered environment executable.
		root = filepath.Dir(filepath.Dir(py))
	}
	if root != "" {
		row["version"] = venvVersion(root)
		readPythonPackages(row, venvSiteDirs(root, row["version"]))
		return row
	}

	row["version"] = pythonToolVersion(py)
	const sslStatus = `try:
    import ssl
except ImportError:
    print("false")
else:
    print("true")`
	if out, ok := table.Sh(py, "-I", "-S", "-c", sslStatus); ok && (out == "true" || out == "false") {
		row["ssl"] = out
	}
	readPythonPackages(row, pythonSiteDirs(py))
	return row
}

func pythonToolVersion(py string) string {
	if root := venvRoot(py); root != "" {
		return venvVersion(root)
	}
	out, _ := table.Sh(py, "--version")
	return table.FirstVersion(out)
}

var defaultVenvRoots = []string{"source", "src", "code", "dev", "projects", "work", "repos", "git"}

func (pythonInstalls) Collect(opt table.Options) ([]table.Row, error) {
	var targets []pythonTarget
	seen := map[string]bool{}
	add := func(kind, name, py string) {
		key := filepath.Clean(py)
		if runtime.GOOS == "windows" {
			key = strings.ToLower(key)
		}
		if !seen[key] && table.IsExec(py) {
			seen[key] = true
			targets = append(targets, pythonTarget{kind, name, py})
		}
	}
	home := table.Home()
	installedPython := filepath.Join("bin", "python")
	uvPython := filepath.Join("bin", "python3")
	venvPython := installedPython
	uvDir := filepath.Join(home, ".local", "share", "uv")
	uvInterpreters, uvTools := filepath.Join(uvDir, "python"), filepath.Join(uvDir, "tools")
	pipxDirs := []string{filepath.Join(home, ".local", "share", "pipx", "venvs"), filepath.Join(home, ".local", "pipx", "venvs")}
	if runtime.GOOS == "windows" {
		installedPython, uvPython, venvPython = "python.exe", "python.exe", filepath.Join("Scripts", "python.exe")
		if dir := os.Getenv("APPDATA"); dir != "" {
			uvInterpreters = filepath.Join(dir, "uv", "data", "python")
			uvTools = filepath.Join(dir, "uv", "data", "tools")
		}
		if dir, ok := table.Sh("uv", "python", "dir"); ok && filepath.IsAbs(dir) {
			uvInterpreters = dir
		}
		if dir, ok := table.Sh("uv", "tool", "dir"); ok && filepath.IsAbs(dir) {
			uvTools = dir
		}
		pipxDirs = append(pipxDirs, filepath.Join(home, "pipx", "venvs"))
		if dir, ok := table.Sh("pipx", "environment", "--value", "PIPX_LOCAL_VENVS"); ok && filepath.IsAbs(dir) {
			pipxDirs = append(pipxDirs, dir)
		}
	}

	if out, ok := table.Sh("pyenv", "versions", "--bare"); ok {
		root, _ := table.Sh("pyenv", "root")
		for v := range strings.SplitSeq(out, "\n") {
			if v = strings.TrimSpace(v); v != "" {
				add("pyenv", v, filepath.Join(root, "versions", v, installedPython))
			}
		}
	}
	if out, ok := table.Sh("brew", "list", "--formula"); ok {
		for f := range strings.SplitSeq(out, "\n") {
			if strings.HasPrefix(f, "python@") {
				prefix, _ := table.Sh("brew", "--prefix", f)
				add("brew", f, filepath.Join(prefix, "bin", "python3"))
			}
		}
	}
	// python.org installers
	if ents, err := os.ReadDir("/Library/Frameworks/Python.framework/Versions"); err == nil {
		for _, e := range ents {
			if e.Name() != "Current" {
				add("pythonorg", e.Name(), filepath.Join("/Library/Frameworks/Python.framework/Versions", e.Name(), "bin", "python3"))
			}
		}
	}
	// uv-managed interpreters
	if ents, err := os.ReadDir(uvInterpreters); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				add("uv", e.Name(), filepath.Join(uvInterpreters, e.Name(), uvPython))
			}
		}
	}
	if runtime.GOOS != "windows" {
		add("apple", "system", "/usr/bin/python3")
	}
	// conda base and envs
	for _, base := range []string{"miniconda3", "anaconda3", "miniforge3", "mambaforge"} {
		b := filepath.Join(home, base)
		if !table.Exists(b) {
			continue
		}
		add("conda", "base", filepath.Join(b, installedPython))
		if ents, err := os.ReadDir(filepath.Join(b, "envs")); err == nil {
			for _, e := range ents {
				add("conda", e.Name(), filepath.Join(b, "envs", e.Name(), installedPython))
			}
		}
	}
	// tool environments
	if ents, err := os.ReadDir(uvTools); err == nil {
		for _, e := range ents {
			add("uv-tool", e.Name(), filepath.Join(uvTools, e.Name(), venvPython))
		}
	}
	for _, d := range pipxDirs {
		if ents, err := os.ReadDir(d); err == nil {
			for _, e := range ents {
				add("pipx", e.Name(), filepath.Join(d, e.Name(), venvPython))
			}
		}
	}
	// project venvs
	roots := opt.VenvRoots
	if len(roots) == 0 {
		for _, r := range defaultVenvRoots {
			roots = append(roots, filepath.Join(home, r))
		}
	}
	for _, root := range roots {
		if !table.Exists(root) {
			continue
		}
		root = filepath.Clean(root)
		base := strings.Count(filepath.ToSlash(root), "/")
		// the callback never returns an error, so WalkDir cannot either
		_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil //nolint:nilerr // an unreadable entry is skipped, not fatal
			}
			if d.IsDir() {
				if d.Name() == "node_modules" || d.Name() == ".git" || strings.Count(filepath.ToSlash(p), "/")-base > 6 {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Name() == "pyvenv.cfg" {
				dir := filepath.Dir(p)
				add("venv", filepath.Base(filepath.Dir(dir))+"/"+filepath.Base(dir), filepath.Join(dir, venvPython))
			}
			return nil
		})
	}
	if runtime.GOOS == "windows" {
		for _, p := range registeredWindowsPythons() {
			add(p.kind, p.name, p.py)
		}
		if active := windowsPythonOnPath(); active != "" {
			add("pythonorg", filepath.Base(filepath.Dir(active)), active)
		}
	}

	var rows []table.Row
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(t pythonTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			r := pyInfo(t.kind, t.name, t.py)
			mu.Lock()
			rows = append(rows, r)
			mu.Unlock()
		}(t)
	}
	wg.Wait()
	return rows, nil
}

func windowsPythonOnPath() string {
	for _, name := range []string{"python", "python3"} {
		if p, err := exec.LookPath(name); err == nil && table.IsExec(p) {
			return p
		}
	}
	return ""
}

func init() { table.Register(pythonInstalls{}) }
