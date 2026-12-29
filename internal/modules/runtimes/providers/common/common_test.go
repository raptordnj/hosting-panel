package common_test

import (
	"errors"
	"testing"

	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes"
	"github.com/hosting-panel/hosting-panel/internal/modules/runtimes/providers/common"
)

func TestValidateArgvRejectsShellsEnvWrappersAndWhitespace(t *testing.T) {
	rejected := []struct {
		name string
		argv []string
	}{
		{"empty slice", nil},
		{"empty binary", []string{""}},
		{"leading and trailing whitespace", []string{" npm ", "ci"}},
		{"leading whitespace", []string{" npm", "ci"}},
		{"trailing whitespace", []string{"npm ", "ci"}},
		{"sh -c", []string{"sh", "-c", "echo hi"}},
		{"sh -ec combined flag", []string{"sh", "-ec", "echo hi"}},
		{"bash -e -c split flags", []string{"bash", "-e", "-c", "echo hi"}},
		{"path-qualified /bin/ash -c", []string{"/bin/ash", "-c", "id"}},
		{"bare zsh without -c", []string{"zsh", "build.sh"}},
		{"path-qualified /usr/bin/fish", []string{"/usr/bin/fish", "-c", "id"}},
		{"ksh", []string{"ksh", "-c", "id"}},
		{"csh", []string{"csh", "-c", "id"}},
		{"tcsh", []string{"tcsh", "-c", "id"}},
		{"dash", []string{"/bin/dash", "-c", "id"}},
		{"env wrapping sh", []string{"env", "sh", "-c", "id"}},
		{"path-qualified env with var wrapping bash", []string{"/usr/bin/env", "FOO=1", "/bin/bash", "-c", "id"}},
		{"env with double-dash wrapping sh", []string{"env", "--", "sh", "-c", "id"}},
		{"env nested wrapping sh", []string{"env", "env", "sh", "-c", "id"}},
		{"env -S split-string", []string{"env", "-S", "sh -c id"}},
		{"env --split-string", []string{"env", "--split-string=sh -c id"}},
		{"env missing target", []string{"env", "FOO=1"}},
		{"env target with whitespace", []string{"env", " npm ", "ci"}},
		{"control char in arg", []string{"npm", "run\nbuild"}},
		{"null byte in arg", []string{"npm", "run\x00build"}},
	}

	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			err := common.ValidateArgv("build_command", tc.argv)
			if !errors.Is(err, runtimes.ErrInvalidInput) {
				t.Errorf("ValidateArgv(%q) = %v, want ErrInvalidInput", tc.argv, err)
			}
		})
	}

	allowed := []struct {
		name string
		argv []string
	}{
		{"npm ci", []string{"npm", "ci"}},
		{"npm run build", []string{"npm", "run", "build"}},
		{"hugo minify", []string{"/usr/local/bin/hugo", "--minify"}},
		{"env setting var for npm", []string{"env", "NODE_ENV=production", "npm", "run", "build"}},
		{"env with -u flag for node", []string{"/usr/bin/env", "-u", "DEBUG", "node", "build.mjs"}},
	}

	for _, tc := range allowed {
		t.Run(tc.name, func(t *testing.T) {
			if err := common.ValidateArgv("build_command", tc.argv); err != nil {
				t.Errorf("ValidateArgv(%q) returned unexpected error: %v", tc.argv, err)
			}
		})
	}
}
