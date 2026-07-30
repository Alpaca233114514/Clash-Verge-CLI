package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const maxResponseBytes = 16 << 20

// HTTPDoer is implemented by *http.Client and makes Client easy to test.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

// Client talks to Mihomo's External Controller API.
type Client struct {
	baseURL *url.URL
	secret  string
	http    HTTPDoer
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

// New constructs a Mihomo API client. Only the stable HTTP(S) controller is
// supported by this demo.
func New(endpoint, secret string, doer HTTPDoer) (*Client, error) {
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

	baseURL.Path = strings.TrimRight(baseURL.Path, "/")
	baseURL.RawPath = strings.TrimRight(baseURL.RawPath, "/")
	if doer == nil {
		doer = &http.Client{Timeout: 10 * time.Second}
	}

	return &Client{
		baseURL: baseURL,
		secret:  secret,
		http:    doer,
	}, nil
}

// Endpoint returns the normalized controller endpoint.
func (c *Client) Endpoint() string {
	return c.baseURL.String()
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

func (c *Client) request(
	ctx context.Context,
	method string,
	segments []string,
	query url.Values,
	body any,
	result any,
) error {
	target := *c.baseURL
	decodedPath := strings.TrimRight(target.Path, "/")
	escapedPath := strings.TrimRight(target.EscapedPath(), "/")
	for _, segment := range segments {
		decodedPath += "/" + segment
		escapedPath += "/" + url.PathEscape(segment)
	}
	target.Path = decodedPath
	target.RawPath = escapedPath
	target.RawQuery = query.Encode()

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

	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("read mihomo response: %w", err)
	}
	if len(payload) > maxResponseBytes {
		return fmt.Errorf("mihomo response exceeds %d bytes", maxResponseBytes)
	}

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return &APIError{
			Method:     method,
			StatusCode: resp.StatusCode,
			Status:     resp.Status,
			Body:       strings.TrimSpace(string(payload)),
		}
	}
	if result == nil || len(bytes.TrimSpace(payload)) == 0 {
		return nil
	}
	if err := json.Unmarshal(payload, result); err != nil {
		return fmt.Errorf("decode mihomo response: %w", err)
	}
	return nil
}
