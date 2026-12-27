package locales

import (
	"testing"
)

func TestCatalogsHaveSameNonEmptyKeys(t *testing.T) {
	english := All("en")
	hindi := All("hi")
	if len(english) == 0 || len(english) != len(hindi) {
		t.Fatalf("locale key counts differ: en=%d hi=%d", len(english), len(hindi))
	}
	for key, value := range english {
		if value == "" {
			t.Errorf("English locale key %q is empty", key)
		}
		if hindi[key] == "" {
			t.Errorf("Hindi locale key %q is missing or empty", key)
		}
	}
}

func TestNormalizeAndFallback(t *testing.T) {
	if got := Normalize("hi-IN"); got != "hi" {
		t.Fatalf("Normalize(hi-IN) = %q", got)
	}
	if got := Normalize("fr-FR"); got != "en" {
		t.Fatalf("Normalize(fr-FR) = %q", got)
	}
	if got := Text("hi", "verdict.dont_open"); got != "न खोलें" {
		t.Fatalf("Hindi verdict = %q", got)
	}
	if got := Text("hi", "missing.key"); got != "missing.key" {
		t.Fatalf("missing key fallback = %q", got)
	}
}
