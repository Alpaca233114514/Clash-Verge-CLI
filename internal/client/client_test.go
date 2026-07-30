package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVersionSendsBearerSecret(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/version" {
			t.Errorf("request = %s %s, want GET /version", r.Method, r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer top-secret" {
			t.Errorf("Authorization = %q, want Bearer secret", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"meta":true,"version":"v1.19.0"}`))
	}))
	defer server.Close()

	api, err := New(server.URL+"/", "top-secret", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	version, err := api.Version(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if version.Version != "v1.19.0" || !version.Meta {
		t.Fatalf("Version() = %#v", version)
	}
	if api.Endpoint() != server.URL {
		t.Fatalf("Endpoint() = %q, want %q", api.Endpoint(), server.URL)
	}
}

func TestConfigAndUpdateMode(t *testing.T) {
	t.Parallel()

	var patchedMode string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write([]byte(`{"mode":"rule","mixed-port":7897,"allow-lan":false}`))
		case http.MethodPatch:
			if got := r.Header.Get("Content-Type"); got != "application/json" {
				t.Errorf("Content-Type = %q", got)
			}
			var payload struct {
				Mode string `json:"mode"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode body: %v", err)
			}
			patchedMode = payload.Mode
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected method %s", r.Method)
		}
	}))
	defer server.Close()

	api, err := New(server.URL, "", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	config, err := api.Config(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if config.Mode != "rule" || config.MixedPort != 7897 {
		t.Fatalf("Config() = %#v", config)
	}
	if err := api.UpdateMode(context.Background(), "global"); err != nil {
		t.Fatal(err)
	}
	if patchedMode != "global" {
		t.Fatalf("patched mode = %q", patchedMode)
	}
}

func TestProxyOperationsEscapeNamesAndEncodeQueries(t *testing.T) {
	t.Parallel()

	requestNumber := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestNumber++
		switch requestNumber {
		case 1:
			if got := r.URL.EscapedPath(); got != "/proxies/Group%2FOne" {
				t.Errorf("escaped path = %q", got)
			}
			_, _ = w.Write([]byte(`{"name":"Group/One","type":"Selector","now":"HK 01","all":["HK 01","JP 01"]}`))
		case 2:
			if r.Method != http.MethodPut {
				t.Errorf("method = %s, want PUT", r.Method)
			}
			if got := r.URL.EscapedPath(); got != "/proxies/Group%2FOne" {
				t.Errorf("escaped path = %q", got)
			}
			var payload map[string]string
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Errorf("decode body: %v", err)
			}
			if payload["name"] != "JP 01" {
				t.Errorf("selected name = %q", payload["name"])
			}
			w.WriteHeader(http.StatusNoContent)
		case 3:
			if got := r.URL.EscapedPath(); got != "/proxies/HK%2001/delay" {
				t.Errorf("escaped path = %q", got)
			}
			if got := r.URL.Query().Get("url"); got != "https://example.com/generate_204?a=1&b=2" {
				t.Errorf("url query = %q", got)
			}
			if got := r.URL.Query().Get("timeout"); got != "2500" {
				t.Errorf("timeout query = %q", got)
			}
			_, _ = w.Write([]byte(`{"delay":42,"meanDelay":45}`))
		default:
			t.Errorf("unexpected request %d", requestNumber)
		}
	}))
	defer server.Close()

	api, err := New(server.URL, "", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	group, err := api.Proxy(context.Background(), "Group/One")
	if err != nil {
		t.Fatal(err)
	}
	if group.Now != "HK 01" || len(group.All) != 2 {
		t.Fatalf("Proxy() = %#v", group)
	}
	if err := api.SelectProxy(context.Background(), "Group/One", "JP 01"); err != nil {
		t.Fatal(err)
	}
	delay, err := api.ProxyDelay(
		context.Background(),
		"HK 01",
		"https://example.com/generate_204?a=1&b=2",
		2500,
	)
	if err != nil {
		t.Fatal(err)
	}
	if delay.Delay != 42 || delay.MeanDelay != 45 {
		t.Fatalf("ProxyDelay() = %#v", delay)
	}
}

func TestProxiesHandlesEmptyMap(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer server.Close()

	api, err := New(server.URL, "", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	proxies, err := api.Proxies(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if proxies == nil || len(proxies) != 0 {
		t.Fatalf("Proxies() = %#v, want non-nil empty map", proxies)
	}
}

func TestAPIErrorIncludesResponse(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"message":"unauthorized"}`, http.StatusUnauthorized)
	}))
	defer server.Close()

	api, err := New(server.URL, "", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = api.Version(context.Background())
	if err == nil {
		t.Fatal("Version() error = nil")
	}
	var apiError *APIError
	if !errors.As(err, &apiError) {
		t.Fatalf("error type = %T, want *APIError", err)
	}
	if apiError.StatusCode != http.StatusUnauthorized || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("error = %#v", apiError)
	}
}

func TestNewRejectsUnsafeOrInvalidEndpoints(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		endpoint string
	}{
		{name: "empty", endpoint: ""},
		{name: "unsupported scheme", endpoint: "unix:///tmp/mihomo.sock"},
		{name: "missing host", endpoint: "http:///api"},
		{name: "credentials", endpoint: "http://user:password@localhost:9090"},
		{name: "query", endpoint: "http://localhost:9090?secret=bad"},
		{name: "fragment", endpoint: "http://localhost:9090/#fragment"},
	}
	for _, test := range tests {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if _, err := New(test.endpoint, "", nil); err == nil {
				t.Fatalf("New(%q) error = nil", test.endpoint)
			}
		})
	}
}

func TestRequestPreservesEndpointBasePath(t *testing.T) {
	t.Parallel()

	doer := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/api/version" {
			t.Fatalf("path = %q, want /api/version", r.URL.Path)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Status:     "200 OK",
			Body:       io.NopCloser(strings.NewReader(`{"version":"test"}`)),
			Header:     make(http.Header),
			Request:    r,
		}, nil
	})
	api, err := New("https://localhost:9090/api/", "", doer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := api.Version(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestConnectionOperationsAndFlexiblePorts(t *testing.T) {
	t.Parallel()

	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.EscapedPath())
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/connections":
			_, _ = w.Write([]byte(`{
				"downloadTotal": 200,
				"uploadTotal": 100,
				"memory": 300,
				"connections": [{
					"id": "one",
					"metadata": {
						"network": "tcp",
						"sourceIP": "127.0.0.1",
						"sourcePort": "1234",
						"destinationIP": "1.1.1.1",
						"destinationPort": 443
					},
					"upload": 10,
					"download": 20,
					"start": "2026-07-30T01:02:03Z",
					"chains": ["Proxy"],
					"providerChains": ["Provider"],
					"rule": "MATCH"
				}]
			}`))
		case r.Method == http.MethodDelete && r.URL.Path == "/connections/one":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && r.URL.Path == "/connections":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	api, err := New(server.URL, "", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := api.Connections(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.UploadTotal != 100 || snapshot.DownloadTotal != 200 || snapshot.Memory != 300 {
		t.Fatalf("snapshot totals = %#v", snapshot)
	}
	if len(snapshot.Connections) != 1 ||
		snapshot.Connections[0].Metadata.SourcePort != 1234 ||
		snapshot.Connections[0].Metadata.DestinationPort != 443 {
		t.Fatalf("connections = %#v", snapshot.Connections)
	}
	if err := api.CloseConnection(context.Background(), "one"); err != nil {
		t.Fatal(err)
	}
	if err := api.CloseAllConnections(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(requests, ","); got !=
		"GET /connections,DELETE /connections/one,DELETE /connections" {
		t.Fatalf("requests = %q", got)
	}
}

func TestProviderOperationsEscapeNames(t *testing.T) {
	t.Parallel()

	var requests []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.EscapedPath())
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/providers/proxies":
			_, _ = w.Write([]byte(`{
				"providers": {
					"A/B": {
						"name": "A/B",
						"type": "Proxy",
						"vehicleType": "HTTP",
						"proxies": [{"name":"HK","type":"Shadowsocks"}],
						"testUrl": "https://example.com/204",
						"expectedStatus": "204",
						"updatedAt": "2026-07-30T01:02:03Z",
						"subscriptionInfo": {
							"Upload": 1,
							"Download": 2,
							"Total": 100,
							"Expire": 200
						}
					}
				}
			}`))
		case r.Method == http.MethodGet && r.URL.Path == "/providers/proxies/A/B":
			_, _ = w.Write([]byte(`{"name":"A/B","type":"Proxy","vehicleType":"HTTP","proxies":[]}`))
		case r.Method == http.MethodPut && r.URL.Path == "/providers/proxies/A/B":
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodGet && r.URL.Path == "/providers/proxies/A/B/healthcheck":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	api, err := New(server.URL, "", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	providers, err := api.Providers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	provider := providers["A/B"]
	if provider.Name != "A/B" || len(provider.Proxies) != 1 ||
		provider.SubscriptionInfo == nil || provider.SubscriptionInfo.Total != 100 {
		t.Fatalf("provider = %#v", provider)
	}
	if _, err := api.Provider(context.Background(), "A/B"); err != nil {
		t.Fatal(err)
	}
	if err := api.UpdateProvider(context.Background(), "A/B"); err != nil {
		t.Fatal(err)
	}
	if err := api.HealthCheckProvider(context.Background(), "A/B"); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"GET /providers/proxies",
		"GET /providers/proxies/A%2FB",
		"PUT /providers/proxies/A%2FB",
		"GET /providers/proxies/A%2FB/healthcheck",
	}
	if got := strings.Join(requests, ","); got != strings.Join(want, ",") {
		t.Fatalf("requests = %q, want %q", got, strings.Join(want, ","))
	}
}

func TestProviderUpdatePropagatesServiceUnavailable(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"message":"update failed"}`, http.StatusServiceUnavailable)
	}))
	defer server.Close()

	api, err := New(server.URL, "", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	err = api.UpdateProvider(context.Background(), "broken")
	var apiError *APIError
	if !errors.As(err, &apiError) || apiError.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("error = %#v", err)
	}
}

func TestProviderGetPropagatesNotFound(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"message":"not found"}`, http.StatusNotFound)
	}))
	defer server.Close()

	api, err := New(server.URL, "", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = api.Provider(context.Background(), "missing")
	var apiError *APIError
	if !errors.As(err, &apiError) || apiError.StatusCode != http.StatusNotFound {
		t.Fatalf("error = %#v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) Do(r *http.Request) (*http.Response, error) {
	return f(r)
}
