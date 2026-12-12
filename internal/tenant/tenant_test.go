package tenant

import "testing"

func TestCreateAndAuthenticate(t *testing.T) {
	s := NewStore()
	ten, key, err := s.Create("acme", PlanPro)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s.Authenticate(key); !ok || got.ID != ten.ID {
		t.Fatal("valid key must authenticate to its tenant")
	}
	if _, ok := s.Authenticate("aegis_deadbeef"); ok {
		t.Fatal("unknown key must not authenticate")
	}
	if _, ok := s.Authenticate(ten.ID); ok {
		t.Fatal("tenant id is not an API key")
	}
	if ten.keyHash == key {
		t.Fatal("API key must be stored hashed, not plaintext")
	}
}
