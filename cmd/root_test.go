package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Alpaca233114514/Clash-Verge-CLI/internal/client"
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
	for _, field := range []string{"Loopback: true", "TLS: false", "Authenticated: false", "Redirects disabled: true"} {
		if !strings.Contains(stdout, field) {
			t.Fatalf("doctor output missing %q: %q", field, stdout)
		}
	}
}

func TestConnectionListShowAndClose(t *testing.T) {
	const olderID = "11111111-1111-1111-1111-111111111111"
	const newerID = "22222222-2222-2222-2222-222222222222"

	var deletes []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write([]byte(`{
				"uploadTotal": 30,
				"downloadTotal": 40,
				"memory": 50,
				"connections": [
					{
						"id": "` + olderID + `",
						"metadata": {
							"network": "tcp",
							"type": "HTTP",
							"sourceIP": "127.0.0.1",
							"sourcePort": "1000",
							"destinationIP": "1.1.1.1",
							"destinationPort": "443",
							"process": "old.exe"
						},
						"upload": 1,
						"download": 2,
						"start": "2026-07-30T01:00:00Z",
						"chains": ["Proxy"],
						"rule": "MATCH"
					},
					{
						"id": "` + newerID + `",
						"metadata": {
							"network": "udp",
							"type": "Tun",
							"sourceIP": "127.0.0.1",
							"sourcePort": 2000,
							"host": "example.com",
							"destinationPort": 53,
							"process": "new.exe"
						},
						"upload": 3,
						"download": 4,
						"start": "2026-07-30T02:00:00Z",
						"chains": ["DNS", "DIRECT"],
						"providerChains": [],
						"rule": "DOMAIN"
					}
				]
			}`))
		case http.MethodDelete:
			deletes = append(deletes, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	stdout, _, err := execute(t, server, "connection", "list", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var list connectionsView
	if err := json.Unmarshal([]byte(stdout), &list); err != nil {
		t.Fatal(err)
	}
	if list.UploadTotalBytes != 30 || len(list.Connections) != 2 ||
		list.Connections[0].ID != newerID ||
		list.Connections[0].Destination != "example.com:53" {
		t.Fatalf("connections = %#v", list)
	}

	stdout, _, err = execute(t, server, "connection", "show", olderID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "Destination: 1.1.1.1:443") ||
		!strings.Contains(stdout, "ID: "+olderID) {
		t.Fatalf("show output = %q", stdout)
	}

	_, _, err = execute(t, server, "connection", "close", "missing")
	if err == nil || !strings.Contains(err.Error(), "is not active") {
		t.Fatalf("missing close error = %v", err)
	}
	if len(deletes) != 0 {
		t.Fatalf("unexpected deletes = %v", deletes)
	}

	stdout, _, err = execute(t, server, "connection", "close", newerID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, newerID) ||
		len(deletes) != 1 || deletes[0] != "/connections/"+newerID {
		t.Fatalf("output = %q, deletes = %v", stdout, deletes)
	}
}

func TestConnectionCloseAllRequiresExplicitConfirmation(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodDelete || r.URL.Path != "/connections" {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	_, _, err := execute(t, server, "connection", "close", "--all")
	if err == nil || !strings.Contains(err.Error(), "requires --yes") {
		t.Fatalf("error = %v", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("requests before confirmation = %d", requests.Load())
	}

	_, _, err = execute(t, server, "connection", "close", "id", "--all", "--yes")
	if err == nil || !strings.Contains(err.Error(), "cannot be used together") {
		t.Fatalf("ambiguous close error = %v", err)
	}
	if requests.Load() != 0 {
		t.Fatalf("requests after ambiguous close = %d", requests.Load())
	}

	stdout, _, err := execute(t, server, "connection", "close", "--all", "--yes")
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "Closed all active connections.\n" || requests.Load() != 1 {
		t.Fatalf("output = %q, requests = %d", stdout, requests.Load())
	}
}

func TestConnectionListEmpty(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"connections":null}`))
	}))
	defer server.Close()

	stdout, _, err := execute(t, server, "connection", "list")
	if err != nil {
		t.Fatal(err)
	}
	if stdout != "No active connections.\n" {
		t.Fatalf("output = %q", stdout)
	}
}

func TestProviderCommands(t *testing.T) {
	var updates atomic.Int32
	var healthChecks atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/providers/proxies":
			_, _ = w.Write([]byte(`{
				"providers": {
					"ZZ": {"name":"ZZ","type":"Proxy","vehicleType":"HTTP","proxies":[]},
					"AA": {
						"name":"AA",
						"type":"Proxy",
						"vehicleType":"File",
						"proxies":[{"name":"JP","type":"Vmess"}],
						"testUrl":"https://example.com/204",
						"subscriptionInfo":{"Upload":1,"Download":2,"Total":100}
					}
				}
			}`))
		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/providers/proxies/A%2FB":
			_, _ = w.Write([]byte(`{"name":"A/B","type":"Proxy","vehicleType":"HTTP","proxies":[]}`))
		case r.Method == http.MethodPut && r.URL.EscapedPath() == "/providers/proxies/A%2FB":
			updates.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.EscapedPath() == "/providers/proxies/A%2FB/healthcheck":
			healthChecks.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	stdout, _, err := execute(t, server, "provider", "list", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var providers []client.Provider
	if err := json.Unmarshal([]byte(stdout), &providers); err != nil {
		t.Fatal(err)
	}
	if len(providers) != 2 || providers[0].Name != "AA" || providers[1].Name != "ZZ" ||
		providers[0].SubscriptionInfo == nil {
		t.Fatalf("providers = %#v", providers)
	}

	stdout, _, err = execute(t, server, "provider", "show", "A/B")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "Name: A/B") {
		t.Fatalf("show output = %q", stdout)
	}

	if _, _, err := execute(t, server, "provider", "update", "A/B"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := execute(t, server, "provider", "healthcheck", "A/B"); err != nil {
		t.Fatal(err)
	}
	if updates.Load() != 1 || healthChecks.Load() != 1 {
		t.Fatalf("updates = %d, healthchecks = %d", updates.Load(), healthChecks.Load())
	}
}

func TestProviderUpdatePropagatesAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"message":"update failed"}`, http.StatusServiceUnavailable)
	}))
	defer server.Close()

	_, _, err := execute(t, server, "provider", "update", "broken")
	if err == nil || !strings.Contains(err.Error(), "503") ||
		!strings.Contains(err.Error(), "update failed") {
		t.Fatalf("error = %v", err)
	}
}

func TestRuleListFiltersAndShow(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"rules":[
			{"index":0,"type":"DOMAIN","payload":"one.example","proxy":"Proxy","size":-1,"extra":{"disabled":false,"hitCount":2}},
			{"index":1,"type":"DOMAIN-SUFFIX","payload":"two.example","proxy":"DIRECT","size":-1,"extra":{"disabled":true,"hitCount":9}},
			{"index":2,"type":"DOMAIN","payload":"three.example","proxy":"Proxy","size":-1}
		]}`))
	}))
	defer server.Close()
	stdout, _, err := execute(t, server, "rule", "list", "--type", "domain", "--proxy", "Proxy", "--enabled", "--limit", "1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "one.example") || strings.Contains(stdout, "three.example") || strings.Contains(stdout, "two.example") {
		t.Fatalf("filtered output = %q", stdout)
	}
	stdout, _, err = execute(t, server, "rule", "show", "1", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var rule client.Rule
	if err := json.Unmarshal([]byte(stdout), &rule); err != nil || rule.Index != 1 || rule.Extra == nil || !rule.Extra.Disabled {
		t.Fatalf("rule = %#v, decode error = %v", rule, err)
	}
	if _, _, err := execute(t, server, "rule", "show", "-1"); err == nil {
		t.Fatal("negative rule index was accepted")
	}
	if _, _, err := execute(t, server, "rule", "list", "--enabled", "--disabled"); err == nil {
		t.Fatal("mutually exclusive state filters were accepted")
	}
}

func TestDNSQueryJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dns/query" || r.URL.Query().Get("name") != "example.com" || r.URL.Query().Get("type") != "AAAA" {
			t.Errorf("request = %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"Status":0,"Question":[{"Name":"example.com.","Qtype":28,"Qclass":1}],"RA":true,"Answer":[{"name":"example.com.","type":28,"TTL":30,"data":"2001:db8::1"}]}`))
	}))
	defer server.Close()
	stdout, _, err := execute(t, server, "dns", "query", "example.com", "--type", "aaaa", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(stdout), &result); err != nil {
		t.Fatal(err)
	}
	if result["status"] != float64(0) || result["recursion_available"] != true {
		t.Fatalf("DNS result = %#v", result)
	}
}

func TestTrafficAndMemorySnapshots(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flusher := w.(http.Flusher)
		switch r.URL.Path {
		case "/traffic":
			_, _ = w.Write([]byte(`{"up":10,"down":20,"upTotal":30,"downTotal":40}` + "\n"))
			flusher.Flush()
		case "/memory":
			_, _ = w.Write([]byte(`{"inuse":0,"oslimit":0}` + "\n" + `{"inuse":2048,"oslimit":4096}` + "\n"))
			flusher.Flush()
		}
	}))
	defer server.Close()
	stdout, _, err := execute(t, server, "traffic", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var traffic map[string]any
	if err := json.Unmarshal([]byte(stdout), &traffic); err != nil || traffic["up_total"] != float64(30) {
		t.Fatalf("traffic = %#v, error = %v", traffic, err)
	}
	stdout, _, err = execute(t, server, "memory", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var memory map[string]any
	if err := json.Unmarshal([]byte(stdout), &memory); err != nil || memory["in_use"] != float64(2048) {
		t.Fatalf("memory = %#v, error = %v", memory, err)
	}
}

func TestTrafficWatchUsesNDJSONAndContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"up":1,"down":2,"upTotal":3,"downTotal":4}` + "\n"))
		w.(http.Flusher).Flush()
		time.AfterFunc(100*time.Millisecond, cancel)
		<-ctx.Done()
	}))
	defer server.Close()
	t.Setenv("CVCTL_ENDPOINT", "")
	t.Setenv("CVCTL_SECRET", "")
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	root := NewRootCommand(&stdout, &stderr)
	root.SetArgs([]string{"--endpoint", server.URL, "traffic", "--watch", "--json"})
	if err := root.ExecuteContext(ctx); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatalf("watch output = %q", stdout.String())
	}
	for _, line := range lines {
		var sample map[string]any
		if err := json.Unmarshal([]byte(line), &sample); err != nil {
			t.Fatalf("NDJSON line %q: %v", line, err)
		}
	}
}

func TestSecretSourcesAndDeprecation(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer file-secret" {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`{"version":"test"}`))
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(path, []byte("file-secret\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, err := execute(t, server, "--secret-file", path, "doctor", "--json")
	if err != nil || stderr != "" || !json.Valid([]byte(stdout)) {
		t.Fatalf("file secret stdout=%q stderr=%q error=%v", stdout, stderr, err)
	}

	t.Setenv("CVCTL_ENDPOINT", "")
	t.Setenv("CVCTL_SECRET", "")
	var out bytes.Buffer
	var errOut bytes.Buffer
	root := NewRootCommand(&out, &errOut)
	root.SetIn(strings.NewReader("file-secret\n"))
	root.SetArgs([]string{"--endpoint", server.URL, "--secret-stdin", "doctor", "--json"})
	if err := root.Execute(); err != nil || !json.Valid(out.Bytes()) {
		t.Fatalf("stdin secret stdout=%q stderr=%q error=%v", out.String(), errOut.String(), err)
	}

	_, stderr, err = execute(t, server, "--secret", "file-secret", "doctor", "--json")
	if err != nil || !strings.Contains(stderr, "deprecated") {
		t.Fatalf("deprecated stderr=%q error=%v", stderr, err)
	}
	if _, _, err := execute(t, server, "--secret", "file-secret", "--secret-file", path, "doctor"); err == nil {
		t.Fatal("multiple explicit secret sources were accepted")
	}
}

func TestSecretInputBounds(t *testing.T) {
	accepted := strings.Repeat("s", maxSecretBytes)
	if secret, err := readSecret(strings.NewReader(accepted)); err != nil || secret != accepted {
		t.Fatalf("maximum secret length failed: length=%d error=%v", len(secret), err)
	}
	if _, err := readSecret(strings.NewReader(accepted + "x")); err == nil {
		t.Fatal("oversized secret was accepted")
	}
	if _, err := readSecret(strings.NewReader("secret\x00value")); err == nil {
		t.Fatal("NUL secret was accepted")
	}
	if _, err := readSecret(strings.NewReader("\r\n")); err == nil {
		t.Fatal("empty secret was accepted")
	}
}

func TestStatusRequestsVersionAndConfigConcurrently(t *testing.T) {
	var arrived atomic.Int32
	release := make(chan struct{})
	var once sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if arrived.Add(1) == 2 {
			once.Do(func() { close(release) })
		}
		select {
		case <-release:
		case <-time.After(time.Second):
			t.Error("requests were not concurrent")
		}
		if r.URL.Path == "/version" {
			_, _ = w.Write([]byte(`{"version":"v1"}`))
		} else {
			_, _ = w.Write([]byte(`{"mode":"rule"}`))
		}
	}))
	defer server.Close()
	if _, _, err := execute(t, server, "status", "--json"); err != nil {
		t.Fatal(err)
	}
}

func TestHumanOutputSanitizesTerminalControls(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/version" {
			_, _ = w.Write([]byte(`{"version":"v1\u001b[31m\nspoof"}`))
		} else {
			_, _ = w.Write([]byte(`{"mode":"rule\u202e"}`))
		}
	}))
	defer server.Close()
	stdout, _, err := execute(t, server, "status")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsRune(stdout, '\x1b') || strings.ContainsRune(stdout, '\u202e') || strings.Contains(stdout, "\nspoof") {
		t.Fatalf("unsafe output = %q", stdout)
	}
}
