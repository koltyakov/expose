package cli

import (
	"os"
	"strings"
	"testing"
)

// Usage lists flag defaults, and those come from the environment or .env. Help
// and mistyped flags must not show a secret from there.
func TestHelpHidesSecrets(t *testing.T) {
	secrets := map[string]string{
		"EXPOSE_API_KEY":              "dummy-api-key",
		"EXPOSE_API_KEY_PEPPER":       "dummy-pepper",
		"EXPOSE_ACCESS_COOKIE_SECRET": "dummy-cookie-secret",
		"EXPOSE_PASSWORD":             "dummy-password",
		"EXPOSE_TURN_SECRET":          "dummy-turn-secret-dummy-turn-secret",
	}
	for _, tc := range []struct {
		command string
		flags   []string // documented secrets
		env     string   // auth and apikey take secrets from the environment only
	}{
		{command: "server", flags: []string{"api-key-pepper", "access-cookie-secret"}},
		{command: "server version"},
		{command: "pub", flags: []string{"api-key"}},
		{command: "pub list", flags: []string{"api-key"}},
		{command: "pub delete", flags: []string{"api-key"}},
		{command: "pub connect", flags: []string{"api-key"}},
		{command: "list", flags: []string{"api-key"}},
		{command: "static", flags: []string{"api-key"}},
		{command: "tunnel", flags: []string{"api-key"}},
		{command: "soak", flags: []string{"api-key"}},
		{command: "http", flags: []string{"api-key"}, env: "EXPOSE_API_KEY"},
		{command: "login", flags: []string{"api-key"}, env: "EXPOSE_API_KEY"},
		{command: "auth curl", flags: []string{"password"}, env: "EXPOSE_PASSWORD"},
		{command: "apikey create", flags: []string{"api-key-pepper"}, env: "EXPOSE_API_KEY_PEPPER"},
	} {
		for _, arg := range []string{"--help", "--no-such-flag"} {
			t.Run(tc.command+" "+arg, func(t *testing.T) {
				t.Chdir(t.TempDir())
				var dotEnv strings.Builder
				for name, value := range secrets {
					// An empty variable counts as unset, so .env fills it in.
					t.Setenv(name, "")
					dotEnv.WriteString(name + "=" + value + "\n")
				}
				t.Setenv("EXPOSE_DOMAIN", "")
				dotEnv.WriteString("EXPOSE_DOMAIN=from-dotenv.example.com\n")
				if err := os.WriteFile(".env", []byte(dotEnv.String()), 0600); err != nil {
					t.Fatal(err)
				}
				if tc.env != "" {
					t.Setenv(tc.env, secrets[tc.env])
				}

				stdout, stderr := captureIncrementalOutput(t)
				Run(append(strings.Fields(tc.command), arg))
				var output string
				for _, f := range []*os.File{stdout, stderr} {
					data, err := os.ReadFile(f.Name())
					if err != nil {
						t.Fatal(err)
					}
					output += string(data)
				}

				for name, value := range secrets {
					if strings.Contains(output, value) {
						t.Errorf("output contains the value of %s", name)
					}
				}
				for _, name := range tc.flags {
					if !strings.Contains(output, "-"+name+" ") {
						t.Errorf("output does not document --%s", name)
					}
				}
				// Other defaults still show, which proves that .env was read.
				if len(tc.flags) > 0 && tc.env == "" && !strings.Contains(output, `(default "from-dotenv.example.com")`) {
					t.Error("output does not show the server from .env")
				}
			})
		}
	}
}
