package auth

import "testing"

func TestValidatePasswordStrength(t *testing.T) {
	cases := map[string]bool{
		"short1A!":          false,
		"alllowercase12345": false,
		"NoSymbolsHere1234": false,
		"Good-Passw0rd-123": true,
	}
	for pw, ok := range cases {
		if err := ValidatePasswordStrength(pw); (err == nil) != ok {
			t.Errorf("%q: got err=%v want ok=%v", pw, err, ok)
		}
	}
}

func TestUserCan(t *testing.T) {
	var nilUser *User
	if nilUser.Can("alert:read") {
		t.Fatal("nil user must not have permissions")
	}
	u := &User{Perms: map[string]bool{"alert:read": true}}
	if !u.Can("alert:read") || u.Can("rule:deploy") {
		t.Fatal("permission check wrong")
	}
}

func TestHashPassword(t *testing.T) {
	h, err := HashPassword("Good-Passw0rd-123")
	if err != nil || len(h) < 50 {
		t.Fatalf("hash failed: %v", err)
	}
}
