package collectors

import (
	"path/filepath"

	"golang.org/x/sys/windows/registry"
)

// The Python Install Manager and python.org installers publish PEP 514
// registrations. Read those instead of launching a WindowsApps alias, which
// can be a working launcher or an installer placeholder.
func registeredWindowsPythons() []pythonTarget {
	var targets []pythonTarget
	for _, view := range []struct {
		hive   registry.Key
		access uint32
	}{
		{registry.CURRENT_USER, registry.READ},
		{registry.LOCAL_MACHINE, registry.READ | registry.WOW64_64KEY},
		{registry.LOCAL_MACHINE, registry.READ | registry.WOW64_32KEY},
	} {
		root, err := registry.OpenKey(view.hive, `Software\Python`, view.access)
		if err != nil {
			continue
		}
		targets = append(targets, readPythonRegistrations(root, view.access)...)
		_ = root.Close()
	}
	return targets
}

func readPythonRegistrations(root registry.Key, access uint32) []pythonTarget {
	var targets []pythonTarget
	companies, _ := root.ReadSubKeyNames(-1)
	for _, company := range companies {
		key, err := registry.OpenKey(root, company, access)
		if err != nil {
			continue
		}
		tags, _ := key.ReadSubKeyNames(-1)
		for _, tag := range tags {
			install, err := registry.OpenKey(key, tag+`\InstallPath`, access)
			if err != nil {
				continue
			}
			py := pythonRegistrationPath(install, "ExecutablePath")
			if py == "" {
				if dir := pythonRegistrationPath(install, ""); filepath.IsAbs(dir) {
					py = filepath.Join(dir, "python.exe")
				}
			}
			_ = install.Close()
			if filepath.IsAbs(py) {
				targets = append(targets, pythonTarget{"pythonorg", company + "/" + tag, py})
			}
		}
		_ = key.Close()
	}
	return targets
}

func pythonRegistrationPath(install registry.Key, value string) string {
	path, typ, err := install.GetStringValue(value)
	if err != nil {
		return ""
	}
	if typ == registry.EXPAND_SZ {
		path, _ = registry.ExpandString(path)
	}
	return path
}
