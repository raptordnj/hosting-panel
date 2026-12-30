//go:build linux

package access

import (
	"errors"
	"reflect"
	"testing"
)

func TestPTYCredentialEdgeCasesFailClosedAndDropSupplementaryGroups(t *testing.T) {
	cases := []struct {
		name       string
		euid       int
		uid        uint32
		gid        uint32
		wantNil    bool
		wantGroups []uint32
		wantErr    error
	}{
		{
			name:    "root euid rejects uid=0 gid=0",
			euid:    0,
			uid:     0,
			gid:     0,
			wantErr: ErrInvalidConfig,
		},
		{
			name:    "root euid rejects uid=0 non-zero gid",
			euid:    0,
			uid:     0,
			gid:     1001,
			wantErr: ErrInvalidConfig,
		},
		{
			name:    "root euid rejects non-zero uid gid=0",
			euid:    0,
			uid:     1001,
			gid:     0,
			wantErr: ErrInvalidConfig,
		},
		{
			name:       "root euid drops supplementary groups to matching gid",
			euid:       0,
			uid:        1001,
			gid:        1001,
			wantGroups: []uint32{1001},
		},
		{
			name:       "root euid drops supplementary groups to distinct gid",
			euid:       0,
			uid:        1001,
			gid:        2002,
			wantGroups: []uint32{2002},
		},
		{
			name:    "unprivileged euid returns nil credential with zero ids",
			euid:    1000,
			uid:     0,
			gid:     0,
			wantNil: true,
		},
		{
			name:    "unprivileged euid returns nil credential with non-zero ids",
			euid:    1000,
			uid:     1001,
			gid:     1001,
			wantNil: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cred, err := buildPTYCredential(tc.euid, tc.uid, tc.gid)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("buildPTYCredential(%d,%d,%d) err = %v, want %v", tc.euid, tc.uid, tc.gid, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("buildPTYCredential(%d,%d,%d) unexpected err = %v", tc.euid, tc.uid, tc.gid, err)
			}
			if tc.wantNil {
				if cred != nil {
					t.Fatalf("expected nil credential, got %+v", cred)
				}
				return
			}
			if cred == nil {
				t.Fatal("expected non-nil credential")
			}
			if cred.Uid != tc.uid || cred.Gid != tc.gid {
				t.Fatalf("got uid=%d gid=%d, want uid=%d gid=%d", cred.Uid, cred.Gid, tc.uid, tc.gid)
			}
			if cred.NoSetGroups {
				t.Fatal("NoSetGroups must be false so supplementary groups (e.g. root/hosting-panel) are dropped")
			}
			if !reflect.DeepEqual(cred.Groups, tc.wantGroups) {
				t.Fatalf("got Groups=%v, want %v", cred.Groups, tc.wantGroups)
			}
		})
	}
}

func TestBuildRestrictedPTYEnvBlocksDangerousOverrides(t *testing.T) {
	forbidden := []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "ENV", "PROMPT_COMMAND", "IFS", "PATH", "SHELL", "HOME"}
	for _, key := range forbidden {
		t.Run(key, func(t *testing.T) {
			if _, err := buildRestrictedPTYEnv("xterm-256color", "/srv/apps/a", "app_a", "/bin/sh", map[string]string{key: "evil"}); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("expected ErrInvalidConfig for forbidden env %q, got %v", key, err)
			}
		})
	}
	if _, err := buildRestrictedPTYEnv("xterm-256color", "/srv/apps/a", "app_a", "/bin/sh", map[string]string{"APP_ENV": "bad\nINJECT=1"}); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for control char in env value, got %v", err)
	}
}
