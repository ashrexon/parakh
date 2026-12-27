package yxscan

import "testing"

func TestScansOnlyBundledEICARTestSignature(t *testing.T) {
	clean, err := Scan([]byte("ordinary harmless office note"))
	if err != nil {
		t.Fatalf("scan benign fixture: %v", err)
	}
	if len(clean) != 0 {
		t.Fatalf("benign fixture matched rules: %v", clean)
	}
	fixture := []byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)
	matches, err := Scan(fixture)
	if err != nil {
		t.Fatalf("scan standard test fixture: %v", err)
	}
	if len(matches) != 1 || matches[0] != "parakh_eicar_test_string" {
		t.Fatalf("test fixture matches = %v", matches)
	}
}
