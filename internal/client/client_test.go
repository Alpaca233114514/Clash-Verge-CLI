package client

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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

func TestRulesAndDNSQuery(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rules":
			_, _ = io.WriteString(w, `{"rules":[{"index":2,"type":"DOMAIN","payload":"example.com","proxy":"Proxy","size":-1,"extra":{"disabled":false,"hitCount":3}}]}`)
		case "/dns/query":
			if r.URL.Query().Get("name") != "example.com" || r.URL.Query().Get("type") != "AAAA" {
				t.Errorf("query = %q", r.URL.RawQuery)
			}
			_, _ = io.WriteString(w, `{"Status":0,"Question":[{"Name":"example.com.","Qtype":28,"Qclass":1}],"RA":true,"Answer":[{"name":"example.com.","type":28,"TTL":60,"data":"2001:db8::1"}],"future":"ignored"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	api, err := New(server.URL, "", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	rules, err := api.Rules(context.Background())
	if err != nil || len(rules) != 1 || rules[0].Index != 2 || rules[0].Extra == nil || rules[0].Extra.HitCount != 3 {
		t.Fatalf("Rules() = %#v, %v", rules, err)
	}
	response, err := api.DNSQuery(context.Background(), "example.com", "AAAA")
	if err != nil || response.Status != 0 || !response.Available || len(response.Answer) != 1 || response.Answer[0].TTL != 60 {
		t.Fatalf("DNSQuery() = %#v, %v", response, err)
	}
}

func TestStreamingSnapshotsAreBoundedAndMemorySkipsCompatibilityZero(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		flusher := w.(http.Flusher)
		switch r.URL.Path {
		case "/traffic":
			_, _ = io.WriteString(w, `{"up":1`)
			flusher.Flush()
			_, _ = io.WriteString(w, `,"down":2,"upTotal":3,"downTotal":4}`+"\n")
			flusher.Flush()
		case "/memory":
			_, _ = io.WriteString(w, `{"inuse":0,"oslimit":0}`+"\n")
			flusher.Flush()
			_, _ = io.WriteString(w, `{"inuse":4096,"oslimit":8192}`+"\n")
			flusher.Flush()
		}
	}))
	defer server.Close()
	api, err := NewWithOptions(server.URL, "", Options{HTTPDoer: server.Client(), RequestTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	traffic, err := api.TrafficSnapshot(context.Background())
	if err != nil || traffic.Up != 1 || traffic.DownTotal != 4 {
		t.Fatalf("TrafficSnapshot() = %#v, %v", traffic, err)
	}
	memory, err := api.MemorySnapshot(context.Background())
	if err != nil || memory.InUse != 4096 || memory.OSLimit != 8192 {
		t.Fatalf("MemorySnapshot() = %#v, %v", memory, err)
	}
}

func TestStreamIdleTimeoutAndOversizedRecord(t *testing.T) {
	t.Parallel()
	t.Run("idle", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}))
		defer server.Close()
		api, err := New(server.URL, "", server.Client())
		if err != nil {
			t.Fatal(err)
		}
		err = api.StreamTraffic(context.Background(), 20*time.Millisecond, func(Traffic) error { return nil })
		if !errors.Is(err, ErrStreamIdleTimeout) {
			t.Fatalf("error = %v, want ErrStreamIdleTimeout", err)
		}
	})
	t.Run("oversized record", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, strings.Repeat("x", maxStreamRecordBytes+1)+"\n")
		}))
		defer server.Close()
		api, err := New(server.URL, "", server.Client())
		if err != nil {
			t.Fatal(err)
		}
		err = api.StreamTraffic(context.Background(), time.Second, func(Traffic) error { return nil })
		if err == nil || !strings.Contains(err.Error(), "token too long") {
			t.Fatalf("error = %v", err)
		}
	})
}

func TestStreamStopClosesBodyAndUnblocksReader(t *testing.T) {
	t.Parallel()
	body := newBlockingReadCloser(`{"up":1,"down":2}` + "\n")
	doer := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: body, Header: make(http.Header), Request: r}, nil
	})
	api, err := New("https://localhost:9090", "", doer)
	if err != nil {
		t.Fatal(err)
	}
	err = api.StreamTraffic(context.Background(), time.Second, func(Traffic) error { return errStopStream })
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-body.closed:
	case <-time.After(time.Second):
		t.Fatal("response body was not closed")
	}
	select {
	case <-body.readerDone:
	case <-time.After(time.Second):
		t.Fatal("stream reader did not exit after body close")
	}
}

func TestSecureEndpointAndRedirectPolicy(t *testing.T) {
	t.Parallel()
	if _, err := NewWithOptions("http://example.com:9090", "secret", Options{}); err == nil {
		t.Fatal("non-loopback plaintext secret was accepted")
	}
	if _, err := NewWithOptions("http://example.com:9090", "secret", Options{AllowInsecureRemote: true}); err != nil {
		t.Fatalf("explicit insecure override failed: %v", err)
	}
	if _, err := NewWithOptions("https://example.com:9090", "secret", Options{}); err != nil {
		t.Fatalf("remote HTTPS failed: %v", err)
	}

	var destinationHit atomic.Bool
	destination := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		destinationHit.Store(true)
	}))
	defer destination.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", destination.URL)
		w.WriteHeader(http.StatusFound)
	}))
	defer source.Close()
	api, err := NewWithOptions(source.URL, "secret", Options{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = api.Version(context.Background())
	var apiError *APIError
	if !errors.As(err, &apiError) || apiError.StatusCode != http.StatusFound {
		t.Fatalf("redirect error = %#v", err)
	}
	if destinationHit.Load() {
		t.Fatal("redirect destination was contacted")
	}
}

func TestErrorResponseIsSanitizedAndBounded(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, `{"message":"bad\u001b[31m\n`+strings.Repeat("x", maxErrorDisplayRunes+100)+`"}`)
	}))
	defer server.Close()
	api, err := New(server.URL, "", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	_, err = api.Version(context.Background())
	if err == nil || strings.ContainsRune(err.Error(), '\x1b') || strings.Contains(err.Error(), "\n") {
		t.Fatalf("unsafe error = %q", err)
	}
	if len([]rune(err.Error())) > maxErrorDisplayRunes+100 {
		t.Fatalf("error was not bounded: %d runes", len([]rune(err.Error())))
	}
}

func TestSuccessResponseLimit(t *testing.T) {
	t.Parallel()
	doer := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := `{"version":"` + strings.Repeat("x", maxResponseBytes) + `"}`
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header), Request: r}, nil
	})
	api, err := New("https://localhost:9090", "", doer)
	if err != nil {
		t.Fatal(err)
	}
	_, err = api.Version(context.Background())
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("error = %v", err)
	}
}

func BenchmarkStreamTraffic(b *testing.B) {
	const records = 1000
	payload := strings.Repeat(`{"up":1,"down":2,"upTotal":3,"downTotal":4}`+"\n", records)
	doer := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(strings.NewReader(payload)), Header: make(http.Header), Request: r}, nil
	})
	api, err := New("https://localhost:9090", "", doer)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		count := 0
		err := api.StreamTraffic(context.Background(), time.Minute, func(Traffic) error {
			count++
			return nil
		})
		if !errors.Is(err, io.EOF) || count != records {
			b.Fatalf("count=%d error=%v", count, err)
		}
	}
}

type blockingReadCloser struct {
	reader     *strings.Reader
	closed     chan struct{}
	readerDone chan struct{}
	closeOnce  sync.Once
	doneOnce   sync.Once
}

func newBlockingReadCloser(initial string) *blockingReadCloser {
	return &blockingReadCloser{
		reader:     strings.NewReader(initial),
		closed:     make(chan struct{}),
		readerDone: make(chan struct{}),
	}
}

func (r *blockingReadCloser) Read(payload []byte) (int, error) {
	if r.reader.Len() > 0 {
		return r.reader.Read(payload)
	}
	<-r.closed
	r.doneOnce.Do(func() { close(r.readerDone) })
	return 0, io.EOF
}

func (r *blockingReadCloser) Close() error {
	r.closeOnce.Do(func() { close(r.closed) })
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) Do(r *http.Request) (*http.Response, error) {
	return f(r)
}
