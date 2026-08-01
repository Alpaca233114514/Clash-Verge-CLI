package client

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	maxResponseBytes      = 16 << 20
	maxErrorResponseBytes = 64 << 10
	maxErrorDisplayRunes  = 4 << 10
	maxStreamRecordBytes  = 64 << 10
	defaultRequestTimeout = 10 * time.Second
)

// ErrStreamIdleTimeout is returned when a streaming endpoint stops producing
// samples for the configured idle period.
var ErrStreamIdleTimeout = errors.New("mihomo stream idle timeout")

// HTTPDoer is implemented by *http.Client and makes Client easy to test.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// Options configures transport policy and request bounds.
type Options struct {
	HTTPDoer            HTTPDoer
	RequestTimeout      time.Duration
	AllowInsecureRemote bool
}

// Client talks to Mihomo's External Controller API.
type Client struct {
	baseURL           *url.URL
	secret            string
	http              HTTPDoer
	requestTimeout    time.Duration
	redirectsDisabled bool
}

// APIError describes a non-2xx response from Mihomo.
type APIError struct {
	Method     string
	StatusCode int
	Status     string
	Body       string
}

func (e *APIError) Error() string {
	if e.Body == "" {
		return fmt.Sprintf("mihomo %s failed: %s", e.Method, e.Status)
	}
	return fmt.Sprintf("mihomo %s failed: %s: %s", e.Method, e.Status, e.Body)
}

// Version is the response returned by GET /version.
type Version struct {
	Meta    bool   `json:"meta"`
	Premium bool   `json:"premium,omitempty"`
	Version string `json:"version"`
}

// Config contains the running configuration fields used by cvctl.
type Config struct {
	Mode       string `json:"mode"`
	MixedPort  int    `json:"mixed-port,omitempty"`
	Port       int    `json:"port,omitempty"`
	SocksPort  int    `json:"socks-port,omitempty"`
	AllowLAN   bool   `json:"allow-lan"`
	IPv6       bool   `json:"ipv6"`
	LogLevel   string `json:"log-level,omitempty"`
	ExternalUI string `json:"external-ui,omitempty"`
}

// Proxy describes either a proxy node or a policy group.
type Proxy struct {
	Name    string         `json:"name"`
	Type    string         `json:"type"`
	UDP     bool           `json:"udp"`
	Now     string         `json:"now,omitempty"`
	All     []string       `json:"all,omitempty"`
	History []DelayHistory `json:"history,omitempty"`
	Hidden  bool           `json:"hidden,omitempty"`
	Alive   bool           `json:"alive,omitempty"`
}

// DelayHistory is one recorded health-check result.
type DelayHistory struct {
	Time  string `json:"time"`
	Delay int    `json:"delay"`
}

// Delay is returned by a proxy latency test.
type Delay struct {
	Delay     int `json:"delay"`
	MeanDelay int `json:"meanDelay,omitempty"`
}

// RuleExtra contains runtime rule statistics exposed by newer Mihomo builds.
type RuleExtra struct {
	Disabled  bool      `json:"disabled"`
	HitCount  uint64    `json:"hitCount"`
	HitAt     time.Time `json:"hitAt"`
	MissCount uint64    `json:"missCount"`
	MissAt    time.Time `json:"missAt"`
}

// Rule is one running routing rule.
type Rule struct {
	Index   int        `json:"index"`
	Type    string     `json:"type"`
	Payload string     `json:"payload"`
	Proxy   string     `json:"proxy"`
	Size    int        `json:"size"`
	Extra   *RuleExtra `json:"extra,omitempty"`
}

// DNSQuestion is a DNS question returned by Mihomo.
type DNSQuestion struct {
	Name  string `json:"Name"`
	QType uint16 `json:"Qtype"`
	Class uint16 `json:"Qclass"`
}

// DNSRecord is one DNS resource record returned by Mihomo.
type DNSRecord struct {
	Name string `json:"name"`
	Type uint16 `json:"type"`
	TTL  uint32 `json:"TTL"`
	Data string `json:"data"`
}

// DNSResponse is returned by GET /dns/query.
type DNSResponse struct {
	Status     int           `json:"Status"`
	Question   []DNSQuestion `json:"Question,omitempty"`
	Truncated  bool          `json:"TC"`
	Recursive  bool          `json:"RD"`
	Available  bool          `json:"RA"`
	Authentic  bool          `json:"AD"`
	Checking   bool          `json:"CD"`
	Answer     []DNSRecord   `json:"Answer,omitempty"`
	Authority  []DNSRecord   `json:"Authority,omitempty"`
	Additional []DNSRecord   `json:"Additional,omitempty"`
}

// Traffic is one sample from GET /traffic.
type Traffic struct {
	Up        int64 `json:"up"`
	Down      int64 `json:"down"`
	UpTotal   int64 `json:"upTotal"`
	DownTotal int64 `json:"downTotal"`
}

// Memory is one sample from GET /memory.
type Memory struct {
	InUse   uint64 `json:"inuse"`
	OSLimit uint64 `json:"oslimit"`
}

// Port accepts both Mihomo's string-encoded ports and numeric ports returned by
// compatible controllers.
type Port uint16

func (p *Port) UnmarshalJSON(data []byte) error {
	raw := strings.TrimSpace(string(data))
	if raw == "" || raw == "null" || raw == `""` {
		*p = 0
		return nil
	}
	if strings.HasPrefix(raw, `"`) {
		value, err := strconv.Unquote(raw)
		if err != nil {
			return fmt.Errorf("decode port: %w", err)
		}
		raw = value
	}
	value, err := strconv.ParseUint(raw, 10, 16)
	if err != nil {
		return fmt.Errorf("decode port %q: %w", raw, err)
	}
	*p = Port(value)
	return nil
}

// ConnectionMetadata contains the address and process fields used by cvctl.
type ConnectionMetadata struct {
	Network           string `json:"network"`
	Type              string `json:"type"`
	SourceIP          string `json:"sourceIP"`
	DestinationIP     string `json:"destinationIP"`
	SourcePort        Port   `json:"sourcePort"`
	DestinationPort   Port   `json:"destinationPort"`
	Host              string `json:"host"`
	SniffHost         string `json:"sniffHost"`
	Process           string `json:"process"`
	ProcessPath       string `json:"processPath"`
	InboundIP         string `json:"inboundIP"`
	InboundPort       Port   `json:"inboundPort"`
	InboundName       string `json:"inboundName"`
	RemoteDestination string `json:"remoteDestination"`
}

// Connection is one active Mihomo connection.
type Connection struct {
	ID             string             `json:"id"`
	Metadata       ConnectionMetadata `json:"metadata"`
	Upload         int64              `json:"upload"`
	Download       int64              `json:"download"`
	Start          time.Time          `json:"start"`
	Chains         []string           `json:"chains"`
	ProviderChains []string           `json:"providerChains"`
	Rule           string             `json:"rule"`
	RulePayload    string             `json:"rulePayload"`
}

// ConnectionsSnapshot is returned by GET /connections.
type ConnectionsSnapshot struct {
	DownloadTotal int64        `json:"downloadTotal"`
	UploadTotal   int64        `json:"uploadTotal"`
	Connections   []Connection `json:"connections"`
	Memory        uint64       `json:"memory"`
}

// SubscriptionInfo describes provider quota metadata when Mihomo exposes it.
type SubscriptionInfo struct {
	Upload   int64 `json:"upload"`
	Download int64 `json:"download"`
	Total    int64 `json:"total"`
	Expire   int64 `json:"expire"`
}

// Provider describes one proxy provider returned by Mihomo.
type Provider struct {
	Name             string            `json:"name"`
	Type             string            `json:"type"`
	VehicleType      string            `json:"vehicleType"`
	Proxies          []Proxy           `json:"proxies"`
	TestURL          string            `json:"testUrl"`
	ExpectedStatus   string            `json:"expectedStatus"`
	UpdatedAt        *time.Time        `json:"updatedAt,omitempty"`
	SubscriptionInfo *SubscriptionInfo `json:"subscriptionInfo,omitempty"`
}

type proxiesResponse struct {
	Proxies map[string]Proxy `json:"proxies"`
}

type providersResponse struct {
	Providers map[string]Provider `json:"providers"`
}

type rulesResponse struct {
	Rules []Rule `json:"rules"`
}

// New constructs a Mihomo API client. Only the stable HTTP(S) controller is
// supported. It retains the original test-friendly signature and applies the
// secure default options.
func New(endpoint, secret string, doer HTTPDoer) (*Client, error) {
	return NewWithOptions(endpoint, secret, Options{HTTPDoer: doer})
}

// NewWithOptions constructs a Mihomo API client with explicit transport
// policy. Plaintext credentials are refused for non-loopback endpoints unless
// the caller deliberately opts in.
func NewWithOptions(endpoint, secret string, options Options) (*Client, error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return nil, fmt.Errorf("endpoint is required")
	}

	baseURL, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("parse endpoint: %w", err)
	}
	if baseURL.Scheme != "http" && baseURL.Scheme != "https" {
		return nil, fmt.Errorf("endpoint scheme must be http or https")
	}
	if baseURL.Host == "" {
		return nil, fmt.Errorf("endpoint must include a host")
	}
	if baseURL.User != nil {
		return nil, fmt.Errorf("endpoint must not contain credentials; use --secret")
	}
	if baseURL.RawQuery != "" || baseURL.Fragment != "" {
		return nil, fmt.Errorf("endpoint must not contain a query or fragment")
	}
	if baseURL.Scheme == "http" && secret != "" && !isLoopbackURL(baseURL) && !options.AllowInsecureRemote {
		return nil, fmt.Errorf("refusing to send a secret to a non-loopback HTTP endpoint; use HTTPS or --allow-insecure-remote")
	}

	baseURL.Path = strings.TrimRight(baseURL.Path, "/")
	baseURL.RawPath = strings.TrimRight(baseURL.RawPath, "/")
	requestTimeout := options.RequestTimeout
	if requestTimeout == 0 {
		requestTimeout = defaultRequestTimeout
	}
	if requestTimeout < 0 {
		return nil, fmt.Errorf("request timeout must be greater than zero")
	}

	doer := options.HTTPDoer
	redirectsDisabled := false
	if doer == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.ResponseHeaderTimeout = requestTimeout
		doer = &http.Client{
			Transport: transport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		redirectsDisabled = true
	}

	return &Client{
		baseURL:           baseURL,
		secret:            secret,
		http:              doer,
		requestTimeout:    requestTimeout,
		redirectsDisabled: redirectsDisabled,
	}, nil
}

// Endpoint returns the normalized controller endpoint.
func (c *Client) Endpoint() string {
	return c.baseURL.String()
}

// Loopback reports whether the endpoint host is a loopback literal or localhost.
func (c *Client) Loopback() bool {
	return isLoopbackURL(c.baseURL)
}

// TLS reports whether the endpoint uses HTTPS.
func (c *Client) TLS() bool {
	return c.baseURL.Scheme == "https"
}

// Authenticated reports whether a Bearer secret is configured.
func (c *Client) Authenticated() bool {
	return c.secret != ""
}

// RedirectsDisabled reports whether the built-in production transport rejects redirects.
func (c *Client) RedirectsDisabled() bool {
	return c.redirectsDisabled
}

func (c *Client) Version(ctx context.Context) (Version, error) {
	var result Version
	err := c.request(ctx, http.MethodGet, []string{"version"}, nil, nil, &result)
	return result, err
}

func (c *Client) Config(ctx context.Context) (Config, error) {
	var result Config
	err := c.request(ctx, http.MethodGet, []string{"configs"}, nil, nil, &result)
	return result, err
}

func (c *Client) UpdateMode(ctx context.Context, mode string) error {
	body := struct {
		Mode string `json:"mode"`
	}{Mode: mode}
	return c.request(ctx, http.MethodPatch, []string{"configs"}, nil, body, nil)
}

func (c *Client) Proxies(ctx context.Context) (map[string]Proxy, error) {
	var result proxiesResponse
	if err := c.request(ctx, http.MethodGet, []string{"proxies"}, nil, nil, &result); err != nil {
		return nil, err
	}
	if result.Proxies == nil {
		result.Proxies = make(map[string]Proxy)
	}
	return result.Proxies, nil
}

func (c *Client) Proxy(ctx context.Context, name string) (Proxy, error) {
	var result Proxy
	err := c.request(ctx, http.MethodGet, []string{"proxies", name}, nil, nil, &result)
	return result, err
}

func (c *Client) SelectProxy(ctx context.Context, group, name string) error {
	body := struct {
		Name string `json:"name"`
	}{Name: name}
	return c.request(ctx, http.MethodPut, []string{"proxies", group}, nil, body, nil)
}

func (c *Client) ProxyDelay(ctx context.Context, name, testURL string, timeoutMS int) (Delay, error) {
	query := url.Values{}
	query.Set("url", testURL)
	query.Set("timeout", fmt.Sprintf("%d", timeoutMS))

	var result Delay
	err := c.request(ctx, http.MethodGet, []string{"proxies", name, "delay"}, query, nil, &result)
	return result, err
}

func (c *Client) Connections(ctx context.Context) (ConnectionsSnapshot, error) {
	var result ConnectionsSnapshot
	err := c.request(ctx, http.MethodGet, []string{"connections"}, nil, nil, &result)
	if result.Connections == nil {
		result.Connections = make([]Connection, 0)
	}
	return result, err
}

func (c *Client) CloseConnection(ctx context.Context, id string) error {
	return c.request(ctx, http.MethodDelete, []string{"connections", id}, nil, nil, nil)
}

func (c *Client) CloseAllConnections(ctx context.Context) error {
	return c.request(ctx, http.MethodDelete, []string{"connections"}, nil, nil, nil)
}

func (c *Client) Providers(ctx context.Context) (map[string]Provider, error) {
	var result providersResponse
	if err := c.request(ctx, http.MethodGet, []string{"providers", "proxies"}, nil, nil, &result); err != nil {
		return nil, err
	}
	if result.Providers == nil {
		result.Providers = make(map[string]Provider)
	}
	return result.Providers, nil
}

func (c *Client) Provider(ctx context.Context, name string) (Provider, error) {
	var result Provider
	err := c.request(ctx, http.MethodGet, []string{"providers", "proxies", name}, nil, nil, &result)
	return result, err
}

func (c *Client) UpdateProvider(ctx context.Context, name string) error {
	return c.request(ctx, http.MethodPut, []string{"providers", "proxies", name}, nil, nil, nil)
}

func (c *Client) HealthCheckProvider(ctx context.Context, name string) error {
	return c.request(
		ctx,
		http.MethodGet,
		[]string{"providers", "proxies", name, "healthcheck"},
		nil,
		nil,
		nil,
	)
}

// Rules returns the active routing rules in controller order.
func (c *Client) Rules(ctx context.Context) ([]Rule, error) {
	var result rulesResponse
	if err := c.request(ctx, http.MethodGet, []string{"rules"}, nil, nil, &result); err != nil {
		return nil, err
	}
	if result.Rules == nil {
		result.Rules = make([]Rule, 0)
	}
	return result.Rules, nil
}

// DNSQuery resolves a name through Mihomo's configured DNS resolver.
func (c *Client) DNSQuery(ctx context.Context, name, queryType string) (DNSResponse, error) {
	query := url.Values{}
	query.Set("name", name)
	query.Set("type", queryType)
	var result DNSResponse
	err := c.request(ctx, http.MethodGet, []string{"dns", "query"}, query, nil, &result)
	return result, err
}

// TrafficSnapshot returns the first traffic sample within the request timeout.
func (c *Client) TrafficSnapshot(ctx context.Context) (Traffic, error) {
	ctx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	var sample Traffic
	err := c.StreamTraffic(ctx, c.requestTimeout, func(value Traffic) error {
		sample = value
		return errStopStream
	})
	return sample, err
}

// MemorySnapshot returns the first meaningful memory sample. Mihomo emits a
// protocol compatibility zero as the first record, which StreamMemory drops.
func (c *Client) MemorySnapshot(ctx context.Context) (Memory, error) {
	ctx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	var sample Memory
	err := c.StreamMemory(ctx, c.requestTimeout, func(value Memory) error {
		sample = value
		return errStopStream
	})
	return sample, err
}

// StreamTraffic consumes bounded newline-delimited traffic samples.
func (c *Client) StreamTraffic(ctx context.Context, idleTimeout time.Duration, consume func(Traffic) error) error {
	return streamJSON(c, ctx, []string{"traffic"}, idleTimeout, 0, consume)
}

// StreamMemory consumes bounded newline-delimited memory samples after
// discarding Mihomo's compatibility zero record.
func (c *Client) StreamMemory(ctx context.Context, idleTimeout time.Duration, consume func(Memory) error) error {
	return streamJSON(c, ctx, []string{"memory"}, idleTimeout, 1, consume)
}

func (c *Client) request(
	ctx context.Context,
	method string,
	segments []string,
	query url.Values,
	body any,
	result any,
) error {
	ctx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()
	target := c.targetURL(segments, query)

	var bodyReader io.Reader
	if body != nil {
		payload, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		bodyReader = bytes.NewReader(payload)
	}

	req, err := http.NewRequestWithContext(ctx, method, target.String(), bodyReader)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("connect to mihomo at %s: %w", c.Endpoint(), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return c.readAPIError(method, resp)
	}
	if result == nil {
		return drainBounded(resp.Body, maxResponseBytes)
	}

	limited := &io.LimitedReader{R: resp.Body, N: maxResponseBytes + 1}
	decoder := json.NewDecoder(limited)
	if err := decoder.Decode(result); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		if limited.N == 0 {
			return fmt.Errorf("mihomo response exceeds %d bytes", maxResponseBytes)
		}
		return fmt.Errorf("decode mihomo response: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != nil && !errors.Is(err, io.EOF) {
		if limited.N == 0 {
			return fmt.Errorf("mihomo response exceeds %d bytes", maxResponseBytes)
		}
		return fmt.Errorf("decode trailing mihomo response: %w", err)
	} else if err == nil {
		return fmt.Errorf("mihomo response contains multiple JSON values")
	}
	if limited.N == 0 {
		return fmt.Errorf("mihomo response exceeds %d bytes", maxResponseBytes)
	}
	return nil
}

var errStopStream = errors.New("stop mihomo stream")

type streamResult[T any] struct {
	value T
	err   error
}

func streamJSON[T any](
	c *Client,
	ctx context.Context,
	segments []string,
	idleTimeout time.Duration,
	skip int,
	consume func(T) error,
) error {
	if idleTimeout <= 0 {
		return fmt.Errorf("stream idle timeout must be greater than zero")
	}
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	target := c.targetURL(segments, nil)
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, target.String(), nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if c.secret != "" {
		req.Header.Set("Authorization", "Bearer "+c.secret)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("connect to mihomo at %s: %w", c.Endpoint(), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return c.readAPIError(http.MethodGet, resp)
	}

	results := make(chan streamResult[T])
	go func() {
		defer close(results)
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 4096), maxStreamRecordBytes)
		remainingSkip := skip
		for scanner.Scan() {
			line := bytes.TrimSpace(scanner.Bytes())
			if len(line) == 0 {
				continue
			}
			var value T
			if err := json.Unmarshal(line, &value); err != nil {
				sendStreamResult(streamCtx, results, streamResult[T]{err: fmt.Errorf("decode mihomo stream record: %w", err)})
				return
			}
			if remainingSkip > 0 {
				remainingSkip--
				continue
			}
			if !sendStreamResult(streamCtx, results, streamResult[T]{value: value}) {
				return
			}
		}
		if err := scanner.Err(); err != nil && streamCtx.Err() == nil {
			sendStreamResult(streamCtx, results, streamResult[T]{err: fmt.Errorf("read mihomo stream: %w", err)})
		}
	}()

	timer := time.NewTimer(idleTimeout)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return ErrStreamIdleTimeout
		case result, ok := <-results:
			if !ok {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return io.EOF
			}
			if result.err != nil {
				return result.err
			}
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(idleTimeout)
			if err := consume(result.value); err != nil {
				if errors.Is(err, errStopStream) {
					return nil
				}
				return err
			}
		}
	}
}

func sendStreamResult[T any](ctx context.Context, target chan<- streamResult[T], result streamResult[T]) bool {
	select {
	case target <- result:
		return true
	case <-ctx.Done():
		return false
	}
}

func (c *Client) targetURL(segments []string, query url.Values) url.URL {
	target := *c.baseURL
	decodedPath := strings.TrimRight(target.Path, "/")
	escapedPath := strings.TrimRight(target.EscapedPath(), "/")
	for _, segment := range segments {
		decodedPath += "/" + segment
		escapedPath += "/" + url.PathEscape(segment)
	}
	target.Path = decodedPath
	target.RawPath = escapedPath
	if query != nil {
		target.RawQuery = query.Encode()
	}
	return target
}

func (c *Client) readAPIError(method string, resp *http.Response) error {
	limited := &io.LimitedReader{R: resp.Body, N: maxErrorResponseBytes + 1}
	payload, err := io.ReadAll(limited)
	if err != nil {
		return fmt.Errorf("read mihomo error response: %w", err)
	}
	truncated := limited.N == 0
	if len(payload) > maxErrorResponseBytes {
		payload = payload[:maxErrorResponseBytes]
		truncated = true
	}
	body := extractErrorMessage(payload)
	if truncated {
		body += " (truncated)"
	}
	return &APIError{Method: method, StatusCode: resp.StatusCode, Status: resp.Status, Body: body}
}

func extractErrorMessage(payload []byte) string {
	var response struct {
		Message string `json:"message"`
	}
	text := ""
	if json.Unmarshal(payload, &response) == nil && response.Message != "" {
		text = response.Message
	} else {
		text = strings.TrimSpace(string(payload))
	}
	text = safeErrorText(text)
	runes := []rune(text)
	if len(runes) > maxErrorDisplayRunes {
		text = string(runes[:maxErrorDisplayRunes]) + "…"
	}
	return text
}

func safeErrorText(value string) string {
	var builder strings.Builder
	for _, r := range value {
		if r == '\n' || r == '\r' || r == '\t' {
			builder.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) || isBidiControl(r) {
			continue
		}
		builder.WriteRune(r)
	}
	return strings.TrimSpace(builder.String())
}

func isBidiControl(r rune) bool {
	return r == '\u061c' || r == '\u200e' || r == '\u200f' ||
		(r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069')
}

func drainBounded(reader io.Reader, max int64) error {
	limited := &io.LimitedReader{R: reader, N: max + 1}
	if _, err := io.Copy(io.Discard, limited); err != nil {
		return fmt.Errorf("read mihomo response: %w", err)
	}
	if limited.N == 0 {
		return fmt.Errorf("mihomo response exceeds %d bytes", max)
	}
	return nil
}

func isLoopbackURL(endpoint *url.URL) bool {
	host := endpoint.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
