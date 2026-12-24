package normalize

import "testing"

func TestScriptPath(t *testing.T) {
	for in, want := range map[string]string{
		"python3 /tmp/opencode/patch_vue.py": "/tmp/opencode/patch_vue.py",
		"/usr/bin/bash /opt/a.sh arg":        "/opt/a.sh",
		"bash -c echo hi":                    "",
		"python3 -u /tmp/x.py":               "/tmp/x.py",
		"ls /tmp/x":                          "",
		"python3 rel.py":                     "",
	} {
		if got := ScriptPath(in); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}
