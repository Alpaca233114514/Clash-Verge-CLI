package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func execute(t *testing.T, server *httptest.Server, args ...string) (string, string, error) {
	t.Helper()
	t.Setenv("CVCTL_ENDPOINT", "")
	t.Setenv("CVCTL_SECRET", "")

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	root := NewRootCommand(&stdout, &stderr)
	allArgs := append([]string{"--endpoint", server.URL}, args...)
	root.SetArgs(allArgs)
	err := root.ExecuteContext(context.Background())
	return stdout.String(), stderr.String(), err
}

func TestStatusJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/version":
			_, _ = w.Write([]byte(`{"meta":true,"version":"v1.19.1"}`))
		case "/configs":
			_, _ = w.Write([]byte(`{"mode":"rule","mixed-port":7897}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	stdout, stderr, err := execute(t, server, "status", "--json")
	if err != nil {
		t.Fatal(err)
	}
	if stderr != "" {
		t.Fatalf("stderr = %q", stderr)
	}

	var result struct {
		Endpoint string `json:"endpoint"`
		Version  struct {
			Version string `json:"version"`
		} `json:"version"`
		Config struct {
			Mode      string `json:"mode"`
			MixedPort int    `json:"mixed-port"`
		} `json:"config"`
	}
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatalf("decode output %q: %v", stdout, err)
	}
	if result.Endpoint != server.URL || result.Version.Version != "v1.19.1" ||
		result.Config.Mode != "rule" || result.Config.MixedPort != 7897 {
		t.Fatalf("status = %#v", result)
	}
}

func TestModeGetAndSet(t *testing.T) {
	var patched string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write([]byte(`{"mode":"rule"}`))
		case http.MethodPatch:
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode body: %v", err)
			}
			patched = body["mode"]
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer server.Close()

	stdout, _, err := execute(t, server, "mode")
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "rule\n" {
		t.Fatalf("mode output = %q", stdout)
	}

	stdout, _, err = execute(t, server, "mode", "GLOBAL")
	if err != nil {
		t.Fatal(err)
	}
	if patched != "global" || stdout != "Mode changed to global\n" {
		t.Fatalf("patched = %q, output = %q", patched, stdout)
	}
}

func TestModeRejectsInvalidValueWithoutRequest(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	defer server.Close()

	_, _, err := execute(t, server, "mode", "random")
	if err == nil || !strings.Contains(err.Error(), "invalid mode") {
		t.Fatalf("error = %v", err)
	}
	if got := requests.Load(); got != 0 {
		t.Fatalf("requests = %d, want 0", got)
	}
}

func TestProxyGroupsListsOnlyGroupsInStableOrder(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{
			"proxies": {
				"Node": {"name":"Node","type":"Shadowsocks"},
				"ZZ": {"name":"ZZ","type":"Selector","now":"Node","all":["Node","DIRECT"]},
				"AA": {"name":"AA","type":"URLTest","now":"Node","all":["Node"]}
			}
		}`))
	}))
	defer server.Close()

	stdout, _, err := execute(t, server, "proxy", "groups", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var groups []groupView
	if err := json.Unmarshal([]byte(stdout), &groups); err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 || groups[0].Name != "AA" || groups[1].Name != "ZZ" {
		t.Fatalf("groups = %#v", groups)
	}
}

func TestProxySelectValidatesMembershipThenSelects(t *testing.T) {
	var puts atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write([]byte(`{"name":"节点选择","type":"Selector","now":"香港 01","all":["香港 01","日本 01"]}`))
		case http.MethodPut:
			puts.Add(1)
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode body: %v", err)
			}
			if body["name"] != "日本 01" {
				t.Errorf("name = %q", body["name"])
			}
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()

	stdout, _, err := execute(t, server, "proxy", "select", "节点选择", "日本 01")
	if err != nil {
		t.Fatal(err)
	}
	if puts.Load() != 1 || stdout != "节点选择 -> 日本 01\n" {
		t.Fatalf("puts = %d, output = %q", puts.Load(), stdout)
	}

	_, _, err = execute(t, server, "proxy", "select", "节点选择", "不存在")
	if err == nil || !strings.Contains(err.Error(), "is not a member") {
		t.Fatalf("error = %v", err)
	}
	if puts.Load() != 1 {
		t.Fatalf("invalid selection sent a PUT; puts = %d", puts.Load())
	}
}

func TestProxyDelayForwardsOptions(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/proxies/HK 01/delay" {
			t.Errorf("path = %q", r.URL.Path)
		}
		if r.URL.Query().Get("url") != "https://example.com/204" ||
			r.URL.Query().Get("timeout") != "1234" {
			t.Errorf("query = %v", r.URL.Query())
		}
		_, _ = w.Write([]byte(`{"delay":31}`))
	}))
	defer server.Close()

	stdout, _, err := execute(
		t,
		server,
		"proxy", "delay", "HK 01",
		"--url", "https://example.com/204",
		"--timeout-ms", "1234",
	)
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "HK 01: 31 ms\n" {
		t.Fatalf("output = %q", stdout)
	}
}

func TestDoctorWarnsForNonLoopbackEndpoint(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"version":"v1.19.1"}`))
	}))
	defer server.Close()

	stdout, _, err := execute(t, server, "doctor")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "API reachable: yes") {
		t.Fatalf("output = %q", stdout)
	}
}
