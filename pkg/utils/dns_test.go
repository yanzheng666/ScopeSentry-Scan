package utils

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestScannerDNSOptionsUsesOnlyApprovedResolver(t *testing.T) {
	want := []string{"udp:223.5.5.5:53"}
	if got := scannerDNSOptions().BaseResolvers; !reflect.DeepEqual(got, want) {
		t.Fatalf("scannerDNSOptions().BaseResolvers = %v, want %v", got, want)
	}
}

func TestKsubdomainVerifyArgs(t *testing.T) {
	tests := []struct {
		name        string
		resolverFile string
		want        []string
	}{
		{
			name:         "uses provided resolver file",
			resolverFile: "/apps/config/resolvers.txt",
			want:          []string{"v", "-f", "/tmp/targets", "-o", "/tmp/results", "-r", "/apps/config/resolvers.txt"},
		},
		{
			name: "omits empty resolver file",
			want: []string{"v", "-f", "/tmp/targets", "-o", "/tmp/results"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ksubdomainVerifyArgs("/tmp/targets", "/tmp/results", tt.resolverFile)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("ksubdomainVerifyArgs() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestKsubdomainResolverFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resolvers.txt")

	if err := os.WriteFile(path, []byte("223.5.5.5\n"), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := ksubdomainResolverFile(path)
	if err != nil {
		t.Fatalf("ksubdomainResolverFile() error = %v", err)
	}
	if got != path {
		t.Fatalf("ksubdomainResolverFile() = %q, want %q", got, path)
	}

	for _, content := range []string{"8.8.8.8\n", "223.5.5.5\n8.8.8.8\n", "not-an-ip\n", ""} {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := ksubdomainResolverFile(path); err == nil {
			t.Errorf("ksubdomainResolverFile(%q) accepted invalid resolver contents %q", path, content)
		}
	}
}
