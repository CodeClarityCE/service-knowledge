package php

import "testing"

// deprecations stores a Packagist response and returns each version's deprecation message.
func deprecations(t *testing.T, body string) map[string]any {
	t.Helper()
	parsed, err := parsePackagist("acme/mail", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	messages := map[string]any{}
	for _, v := range convertPackagistToKnowledge(parsed).Versions {
		messages[v.Version] = v.Extra["Deprecated"]
	}
	return messages
}

func TestAbandonedPackageIsDeprecatedInEveryVersion(t *testing.T) {
	for abandoned, want := range map[string]string{
		`"symfony/mailer"`: "This package is abandoned. Use symfony/mailer instead.",
		`true`:             "This package is abandoned. No replacement was suggested.",
	} {
		// As Packagist sends it: only the first version of a minified response names it.
		got := deprecations(t, `{"minified":"composer/2.0","packages":{"acme/mail":[
			{"version":"v2.0.0","time":"2021-01-01T00:00:00+00:00","abandoned":`+abandoned+`},
			{"version":"v1.0.0","time":"2020-01-01T00:00:00+00:00"}]}}`)

		if got["v2.0.0"] != want || got["v1.0.0"] != want {
			t.Errorf("abandoned %s: got %v, want %q for both versions", abandoned, got, want)
		}
	}
}

func TestMaintainedPackageIsNotDeprecated(t *testing.T) {
	for _, field := range []string{``, `,"abandoned":false`, `,"abandoned":""`, `,"abandoned":null`} {
		got := deprecations(t, `{"packages":{"acme/mail":[{"version":"v1.0.0","time":"2020-01-01T00:00:00+00:00"`+field+`}]}}`)

		if message, stored := got["v1.0.0"]; !stored || message != nil {
			t.Errorf("field %q: got %v, want no message", field, got)
		}
	}
}
