package rule

import "testing"

func TestValidate(t *testing.T) {
	ok := `- rule: Test Rule
  desc: d
  condition: (spawned_process and proc.name=bash)
  output: x
  priority: WARNING
  tags: [test]
`
	if v := Validate(ok); !v.Valid || len(v.Rules) != 1 {
		t.Fatalf("expected valid: %+v", v)
	}
	bad := []string{
		"not: [yaml",
		"[]",
		"- rule: X\n  desc: d\n  condition: c\n  output: o\n  priority: BOGUS\n",
		"- rule: X\n  desc: d\n  condition: (a\n  output: o\n  priority: ERROR\n",
		"- rule: X\n  condition: c\n  output: o\n  priority: ERROR\n",
		"- foo: bar\n",
	}
	for _, b := range bad {
		if Validate(b).Valid {
			t.Errorf("expected invalid: %q", b)
		}
	}
}
