package notify

import "testing"

func TestValidWebhookURL(t *testing.T) {
	for u, want := range map[string]bool{
		"https://oapi.dingtalk.com/robot/send?x=1": true,
		"http://example.com/hook":                  false,
		"https://127.0.0.1/x":                      false,
		"https://169.254.169.254/latest":           false,
		"https://10.0.0.1/":                        false,
		"https://elasticsearch:9200/":              false,
		"https://localhost/":                       false,
		"https://u:p@example.com/":                 false,
	} {
		if got := validWebhookURL(u); got != want {
			t.Errorf("%s: got %v want %v", u, got, want)
		}
	}
}

func TestRecipientsAndHeader(t *testing.T) {
	if validRecipients([]string{"a@b.com\r\nBcc: x@y.z"}) {
		t.Fatal("crlf recipient accepted")
	}
	if headerSafe("a\r\nBcc: x") != "a  Bcc: x" {
		t.Fatal("header not sanitized")
	}
}
