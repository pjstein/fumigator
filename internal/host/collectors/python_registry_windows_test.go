package collectors

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/windows/registry"
)

func TestReadPythonRegistrations(t *testing.T) {
	testDir := t.TempDir()
	keyPath := `Software\FumigatorTest-` + filepath.Base(filepath.Dir(testDir))
	root, existed, err := registry.CreateKey(registry.CURRENT_USER, keyPath, registry.ALL_ACCESS)
	if err != nil {
		t.Fatal(err)
	}
	if existed {
		_ = root.Close()
		t.Fatalf("test registry key already exists: %s", keyPath)
	}
	t.Cleanup(func() {
		for _, name := range []string{`PythonCore\3.13\InstallPath`, `PythonCore\3.13`, `PythonCore\3.12\InstallPath`, `PythonCore\3.12`, "PythonCore"} {
			if err := registry.DeleteKey(root, name); err != nil && !errors.Is(err, registry.ErrNotExist) {
				t.Error(err)
			}
		}
		_ = root.Close()
		if err := registry.DeleteKey(registry.CURRENT_USER, keyPath); err != nil {
			t.Error(err)
		}
	})

	t.Setenv("FUMIGATOR_TEST_PYTHON_INSTALL", testDir)
	managed, _, err := registry.CreateKey(root, `PythonCore\3.13\InstallPath`, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	err = managed.SetExpandStringValue("ExecutablePath", `%FUMIGATOR_TEST_PYTHON_INSTALL%\managed\python.exe`)
	_ = managed.Close()
	if err != nil {
		t.Fatal(err)
	}
	legacy, _, err := registry.CreateKey(root, `PythonCore\3.12\InstallPath`, registry.SET_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	err = legacy.SetStringValue("", filepath.Join(testDir, "legacy"))
	_ = legacy.Close()
	if err != nil {
		t.Fatal(err)
	}

	got := readPythonRegistrations(root, registry.READ)
	for _, want := range []pythonTarget{
		{"pythonorg", "PythonCore/3.13", filepath.Join(testDir, "managed", "python.exe")},
		{"pythonorg", "PythonCore/3.12", filepath.Join(testDir, "legacy", "python.exe")},
	} {
		if !slices.Contains(got, want) {
			t.Errorf("registration paths = %v, missing %v", got, want)
		}
	}
}
