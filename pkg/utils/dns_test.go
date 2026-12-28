package utils

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestStreamKsubdomainResults(t *testing.T) {
	const first = "one.example.com=>192.0.2.1"
	const second = "two.example.com=>192.0.2.2"
	result := make(chan string, 3)
	count, err := streamKsubdomainResults(context.Background(), strings.NewReader(first+"\r\n"+second), result)
	if err != nil || count != 2 || len(result) != 2 {
		t.Fatalf("streamKsubdomainResults() count=%d, buffered=%d, err=%v; want 2 lines and no error", count, len(result), err)
	}
	if got := []string{<-result, <-result}; !reflect.DeepEqual(got, []string{first, second}) {
		t.Fatalf("streamed lines = %q", got)
	}
	count, err = streamKsubdomainResults(context.Background(), strings.NewReader(""), result)
	if err != nil || count != 0 || len(result) != 0 {
		t.Fatalf("empty input: count=%d, buffered=%d, err=%v; want 0 lines and no error", count, len(result), err)
	}
}

func TestStreamKsubdomainResultsCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := make(chan string, 1)
	count, err := streamKsubdomainResults(ctx, strings.NewReader("one.example.com=>192.0.2.1\n"), result)
	if count != 0 || len(result) != 0 || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled input: count=%d, buffered=%d, err=%v; want 0 lines and context.Canceled", count, len(result), err)
	}
}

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
			want:          []string{"v", "-f", "/tmp/targets", "-o", "/tmp/results", "-b", "4k", "-r", "/apps/config/resolvers.txt"},
		},
		{
			name: "omits empty resolver file",
			want: []string{"v", "-f", "/tmp/targets", "-o", "/tmp/results", "-b", "4k"},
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
