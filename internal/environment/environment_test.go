package environment

import "testing"

func TestProduction(t *testing.T) {
	t.Setenv("ENVIRONMENT", "")
	t.Setenv("NODE_ENV", "")
	cases := []struct {
		value string
		want  bool
	}{
		{"", false},
		{"   ", false}, // empty counts as unset
		{"production", true},
		{"prod", true},
		{"staging", true},
		{" Staging ", true},
		{" Production ", true},
		{"PROD", true},
		{"development", false},
		{"test", false},
	}
	for _, c := range cases {
		t.Setenv("SAWABONA_ENVIRONMENT", c.value)
		if got := Production(); got != c.want {
			t.Errorf("SAWABONA_ENVIRONMENT=%q: got %v, want %v", c.value, got, c.want)
		}
	}
}

// ENVIRONMENT and NODE_ENV are the application's. Neither is read, whether
// SAWABONA_ENVIRONMENT is unset or says something else.
func TestOtherVariablesMeanNothing(t *testing.T) {
	for _, name := range []string{"ENVIRONMENT", "NODE_ENV"} {
		t.Setenv("ENVIRONMENT", "")
		t.Setenv("NODE_ENV", "")
		t.Setenv(name, "production")
		for _, sawabona := range []string{"", "development"} {
			t.Setenv("SAWABONA_ENVIRONMENT", sawabona)
			if Production() {
				t.Errorf("%s=production with SAWABONA_ENVIRONMENT=%q must not mean production", name, sawabona)
			}
		}
	}
}
