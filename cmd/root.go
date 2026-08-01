package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/Alpaca233114514/Clash-Verge-CLI/internal/client"
	"github.com/spf13/cobra"
)

const (
	defaultEndpoint    = "http://127.0.0.1:9090"
	defaultTestURL     = "https://www.gstatic.com/generate_204"
	defaultIdleTimeout = 5 * time.Second
	maxSecretBytes     = 64 << 10
)

type options struct {
	endpoint            string
	secret              string
	secretFlag          string
	secretFile          string
	secretStdin         bool
	allowInsecureRemote bool
	json                bool
	timeout             time.Duration
}

type app struct {
	options *options
	out     io.Writer
	errOut  io.Writer
}

// NewRootCommand creates a fully configured cvctl command tree.
func NewRootCommand(out, errOut io.Writer) *cobra.Command {
	opts := &options{
		endpoint: envOrDefault("CVCTL_ENDPOINT", defaultEndpoint),
		timeout:  10 * time.Second,
	}
	application := &app{options: opts, out: out, errOut: errOut}

	root := &cobra.Command{
		Use:           "cvctl",
		Short:         "Control a running Clash Verge Rev / Mihomo instance",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(out)
	root.SetErr(errOut)
	root.PersistentFlags().StringVar(&opts.endpoint, "endpoint", opts.endpoint, "Mihomo External Controller URL")
	root.PersistentFlags().StringVar(&opts.secretFlag, "secret", "", "Mihomo API secret (deprecated; prefer environment, file, or stdin)")
	root.PersistentFlags().StringVar(&opts.secretFile, "secret-file", "", "read Mihomo API secret from a file")
	root.PersistentFlags().BoolVar(&opts.secretStdin, "secret-stdin", false, "read Mihomo API secret from stdin")
	root.PersistentFlags().BoolVar(&opts.allowInsecureRemote, "allow-insecure-remote", false, "allow sending a secret to a non-loopback HTTP endpoint")
	root.PersistentFlags().BoolVar(&opts.json, "json", false, "emit JSON")
	root.PersistentFlags().DurationVar(&opts.timeout, "request-timeout", opts.timeout, "HTTP request timeout")
	root.PersistentPreRunE = func(cmd *cobra.Command, _ []string) error {
		secret, deprecated, err := resolveSecret(cmd, opts)
		if err != nil {
			return err
		}
		opts.secret = secret
		if deprecated {
			fmt.Fprintln(errOut, "Warning: --secret is deprecated because command-line secrets may be exposed; use CVCTL_SECRET, --secret-file, or --secret-stdin.")
		}
		return nil
	}

	root.AddCommand(
		application.newDoctorCommand(),
		application.newStatusCommand(),
		application.newModeCommand(),
		application.newProxyCommand(),
		application.newConnectionCommand(),
		application.newProviderCommand(),
		application.newRuleCommand(),
		application.newDNSCommand(),
		application.newTrafficCommand(),
		application.newMemoryCommand(),
	)
	return root
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func resolveSecret(cmd *cobra.Command, opts *options) (secret string, deprecated bool, err error) {
	flags := cmd.Root().PersistentFlags()
	useFlag := flags.Changed("secret")
	useFile := flags.Changed("secret-file")
	useStdin := opts.secretStdin
	selected := 0
	for _, enabled := range []bool{useFlag, useFile, useStdin} {
		if enabled {
			selected++
		}
	}
	if selected > 1 {
		return "", false, fmt.Errorf("--secret, --secret-file, and --secret-stdin are mutually exclusive")
	}
	if useFlag {
		secret, err := normalizeSecret([]byte(opts.secretFlag))
		return secret, true, err
	}
	if useFile {
		if strings.TrimSpace(opts.secretFile) == "" {
			return "", false, fmt.Errorf("--secret-file requires a path")
		}
		file, err := os.Open(opts.secretFile)
		if err != nil {
			return "", false, fmt.Errorf("open secret file: %w", err)
		}
		defer file.Close()
		secret, err := readSecret(file)
		return secret, false, err
	}
	if useStdin {
		secret, err := readSecret(cmd.InOrStdin())
		return secret, false, err
	}
	environment := os.Getenv("CVCTL_SECRET")
	if environment == "" {
		return "", false, nil
	}
	secret, err = normalizeSecret([]byte(environment))
	return secret, false, err
}

func readSecret(reader io.Reader) (string, error) {
	limited := &io.LimitedReader{R: reader, N: maxSecretBytes + 1}
	payload, err := io.ReadAll(limited)
	if err != nil {
		return "", fmt.Errorf("read secret: %w", err)
	}
	if len(payload) > maxSecretBytes || limited.N == 0 {
		return "", fmt.Errorf("secret exceeds %d bytes", maxSecretBytes)
	}
	return normalizeSecret(payload)
}

func normalizeSecret(payload []byte) (string, error) {
	secret := strings.TrimRight(string(payload), "\r\n")
	if secret == "" {
		return "", fmt.Errorf("secret must not be empty")
	}
	if strings.ContainsRune(secret, '\x00') {
		return "", fmt.Errorf("secret must not contain NUL")
	}
	return secret, nil
}

func (a *app) client() (*client.Client, error) {
	if a.options.timeout <= 0 {
		return nil, fmt.Errorf("--request-timeout must be greater than zero")
	}
	return client.NewWithOptions(
		a.options.endpoint,
		a.options.secret,
		client.Options{
			RequestTimeout:      a.options.timeout,
			AllowInsecureRemote: a.options.allowInsecureRemote,
		},
	)
}

func (a *app) writeJSON(value any) error {
	encoder := json.NewEncoder(a.out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}

func (a *app) newDoctorCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "doctor",
		Short: "Check External Controller connectivity",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			api, err := a.client()
			if err != nil {
				return err
			}
			version, err := api.Version(cmd.Context())
			if err != nil {
				return err
			}

			result := struct {
				Endpoint          string `json:"endpoint"`
				Reachable         bool   `json:"reachable"`
				Loopback          bool   `json:"loopback"`
				TLS               bool   `json:"tls"`
				Authenticated     bool   `json:"authenticated"`
				RedirectsDisabled bool   `json:"redirects_disabled"`
				Version           string `json:"version"`
			}{
				Endpoint:          api.Endpoint(),
				Reachable:         true,
				Loopback:          api.Loopback(),
				TLS:               api.TLS(),
				Authenticated:     api.Authenticated(),
				RedirectsDisabled: api.RedirectsDisabled(),
				Version:           version.Version,
			}
			if a.options.json {
				return a.writeJSON(result)
			}

			fmt.Fprintf(
				a.out,
				"API reachable: yes\nEndpoint: %s\nVersion: %s\nLoopback: %t\nTLS: %t\nAuthenticated: %t\nRedirects disabled: %t\n",
				terminalText(result.Endpoint),
				terminalText(result.Version),
				result.Loopback,
				result.TLS,
				result.Authenticated,
				result.RedirectsDisabled,
			)
			if !result.Loopback {
				fmt.Fprintln(a.out, "Warning: controller endpoint is not loopback; use HTTPS and a strong secret.")
			}
			if !result.Loopback && !result.TLS {
				fmt.Fprintln(a.out, "Warning: remote controller traffic is not encrypted.")
			}
			return nil
		},
	}
}

func (a *app) newStatusCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show Mihomo version and running mode",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			api, err := a.client()
			if err != nil {
				return err
			}
			ctx, cancel := context.WithCancel(cmd.Context())
			defer cancel()
			var version client.Version
			var config client.Config
			var versionErr error
			var configErr error
			var wait sync.WaitGroup
			wait.Add(2)
			go func() {
				defer wait.Done()
				version, versionErr = api.Version(ctx)
				if versionErr != nil {
					cancel()
				}
			}()
			go func() {
				defer wait.Done()
				config, configErr = api.Config(ctx)
				if configErr != nil {
					cancel()
				}
			}()
			wait.Wait()
			if versionErr != nil {
				return versionErr
			}
			if configErr != nil {
				return configErr
			}

			result := struct {
				Endpoint string         `json:"endpoint"`
				Version  client.Version `json:"version"`
				Config   client.Config  `json:"config"`
			}{
				Endpoint: api.Endpoint(),
				Version:  version,
				Config:   config,
			}
			if a.options.json {
				return a.writeJSON(result)
			}

			fmt.Fprintf(
				a.out,
				"Endpoint: %s\nVersion: %s\nMode: %s\n",
				terminalText(result.Endpoint),
				terminalText(version.Version),
				terminalText(config.Mode),
			)
			if config.MixedPort != 0 {
				fmt.Fprintf(a.out, "Mixed port: %d\n", config.MixedPort)
			}
			return nil
		},
	}
}

func (a *app) newModeCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "mode [rule|global|direct]",
		Short: "Get or change the running proxy mode",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := a.client()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				config, err := api.Config(cmd.Context())
				if err != nil {
					return err
				}
				if a.options.json {
					return a.writeJSON(map[string]string{"mode": config.Mode})
				}
				fmt.Fprintln(a.out, terminalText(config.Mode))
				return nil
			}

			mode := strings.ToLower(args[0])
			if mode != "rule" && mode != "global" && mode != "direct" {
				return fmt.Errorf("invalid mode %q: expected rule, global, or direct", args[0])
			}
			if err := api.UpdateMode(cmd.Context(), mode); err != nil {
				return err
			}
			if a.options.json {
				return a.writeJSON(map[string]string{"mode": mode})
			}
			fmt.Fprintf(a.out, "Mode changed to %s\n", mode)
			return nil
		},
	}
}

func (a *app) newProxyCommand() *cobra.Command {
	proxy := &cobra.Command{
		Use:   "proxy",
		Short: "Inspect and control proxies and policy groups",
	}
	proxy.AddCommand(
		a.newProxyGroupsCommand(),
		a.newProxyCurrentCommand(),
		a.newProxySelectCommand(),
		a.newProxyDelayCommand(),
	)
	return proxy
}

type groupView struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Current string   `json:"current"`
	Choices []string `json:"choices"`
}

func (a *app) newProxyGroupsCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "groups",
		Short: "List policy groups",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			api, err := a.client()
			if err != nil {
				return err
			}
			proxies, err := api.Proxies(cmd.Context())
			if err != nil {
				return err
			}

			groups := make([]groupView, 0)
			for name, proxy := range proxies {
				if len(proxy.All) == 0 {
					continue
				}
				groups = append(groups, groupView{
					Name:    name,
					Type:    proxy.Type,
					Current: proxy.Now,
					Choices: proxy.All,
				})
			}
			sort.Slice(groups, func(i, j int) bool { return groups[i].Name < groups[j].Name })

			if a.options.json {
				return a.writeJSON(groups)
			}
			table := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(table, "NAME\tTYPE\tCURRENT\tCHOICES")
			for _, group := range groups {
				fmt.Fprintf(
					table,
					"%s\t%s\t%s\t%d\n",
					terminalText(group.Name),
					terminalText(group.Type),
					terminalText(group.Current),
					len(group.Choices),
				)
			}
			return table.Flush()
		},
	}
}

func (a *app) newProxyCurrentCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "current <group>",
		Short: "Show the selected proxy in a policy group",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := a.client()
			if err != nil {
				return err
			}
			proxy, err := api.Proxy(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if len(proxy.All) == 0 {
				return fmt.Errorf("%q is not a policy group", args[0])
			}
			if a.options.json {
				return a.writeJSON(groupView{
					Name:    args[0],
					Type:    proxy.Type,
					Current: proxy.Now,
					Choices: proxy.All,
				})
			}
			fmt.Fprintln(a.out, terminalText(proxy.Now))
			return nil
		},
	}
}

func (a *app) newProxySelectCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "select <group> <proxy>",
		Short: "Select a proxy in a policy group",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := a.client()
			if err != nil {
				return err
			}
			group, err := api.Proxy(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if len(group.All) == 0 {
				return fmt.Errorf("%q is not a policy group", args[0])
			}
			if !contains(group.All, args[1]) {
				return fmt.Errorf("proxy %q is not a member of group %q", args[1], args[0])
			}
			if err := api.SelectProxy(cmd.Context(), args[0], args[1]); err != nil {
				return err
			}

			result := map[string]string{"group": args[0], "selected": args[1]}
			if a.options.json {
				return a.writeJSON(result)
			}
			fmt.Fprintf(a.out, "%s -> %s\n", terminalText(args[0]), terminalText(args[1]))
			return nil
		},
	}
}

func (a *app) newProxyDelayCommand() *cobra.Command {
	var testURL string
	var timeoutMS int
	command := &cobra.Command{
		Use:   "delay <proxy>",
		Short: "Measure proxy latency",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if _, err := url.ParseRequestURI(testURL); err != nil {
				return fmt.Errorf("invalid --url: %w", err)
			}
			if timeoutMS <= 0 {
				return fmt.Errorf("--timeout-ms must be greater than zero")
			}
			api, err := a.client()
			if err != nil {
				return err
			}
			delay, err := api.ProxyDelay(cmd.Context(), args[0], testURL, timeoutMS)
			if err != nil {
				return err
			}

			result := struct {
				Proxy string `json:"proxy"`
				URL   string `json:"url"`
				Delay int    `json:"delay_ms"`
			}{Proxy: args[0], URL: testURL, Delay: delay.Delay}
			if a.options.json {
				return a.writeJSON(result)
			}
			fmt.Fprintf(a.out, "%s: %d ms\n", terminalText(args[0]), delay.Delay)
			return nil
		},
	}
	command.Flags().StringVar(&testURL, "url", defaultTestURL, "latency test URL")
	command.Flags().IntVar(&timeoutMS, "timeout-ms", 5000, "latency test timeout in milliseconds")
	return command
}

type connectionView struct {
	ID             string    `json:"id"`
	Source         string    `json:"source"`
	Destination    string    `json:"destination"`
	Network        string    `json:"network"`
	Type           string    `json:"type"`
	Host           string    `json:"host,omitempty"`
	Process        string    `json:"process,omitempty"`
	ProcessPath    string    `json:"process_path,omitempty"`
	Rule           string    `json:"rule"`
	RulePayload    string    `json:"rule_payload,omitempty"`
	Chains         []string  `json:"chains"`
	ProviderChains []string  `json:"provider_chains"`
	UploadBytes    int64     `json:"upload_bytes"`
	DownloadBytes  int64     `json:"download_bytes"`
	Start          time.Time `json:"start"`
}

type connectionsView struct {
	UploadTotalBytes   int64            `json:"upload_total_bytes"`
	DownloadTotalBytes int64            `json:"download_total_bytes"`
	MemoryBytes        uint64           `json:"memory_bytes"`
	Connections        []connectionView `json:"connections"`
}

func (a *app) newConnectionCommand() *cobra.Command {
	connection := &cobra.Command{
		Use:     "connection",
		Aliases: []string{"connections"},
		Short:   "Inspect and close active connections",
	}
	connection.AddCommand(
		a.newConnectionListCommand(),
		a.newConnectionShowCommand(),
		a.newConnectionCloseCommand(),
	)
	return connection
}

func (a *app) newConnectionListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List active connections",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			api, err := a.client()
			if err != nil {
				return err
			}
			snapshot, err := api.Connections(cmd.Context())
			if err != nil {
				return err
			}
			result := buildConnectionsView(snapshot)
			if a.options.json {
				return a.writeJSON(result)
			}
			if len(result.Connections) == 0 {
				fmt.Fprintln(a.out, "No active connections.")
				return nil
			}

			table := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(table, "ID\tDESTINATION\tPROCESS\tNETWORK\tRULE\tCHAIN\tUP\tDOWN\tSTART")
			for _, connection := range result.Connections {
				fmt.Fprintf(
					table,
					"%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
					terminalText(connection.ID),
					terminalText(connection.Destination),
					valueOrDash(connection.Process),
					valueOrDash(connection.Network),
					valueOrDash(connection.Rule),
					joinOrDash(connection.Chains),
					formatBytes(connection.UploadBytes),
					formatBytes(connection.DownloadBytes),
					formatTime(connection.Start),
				)
			}
			return table.Flush()
		},
	}
}

func (a *app) newConnectionShowCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "show <id>",
		Short: "Show one active connection",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := a.client()
			if err != nil {
				return err
			}
			snapshot, err := api.Connections(cmd.Context())
			if err != nil {
				return err
			}
			connection, ok := findConnection(buildConnectionsView(snapshot).Connections, args[0])
			if !ok {
				return fmt.Errorf("connection %q is not active", args[0])
			}
			if a.options.json {
				return a.writeJSON(connection)
			}
			writeConnectionDetails(a.out, connection)
			return nil
		},
	}
}

func (a *app) newConnectionCloseCommand() *cobra.Command {
	var all bool
	var yes bool
	command := &cobra.Command{
		Use:   "close [id]",
		Short: "Close one connection or all active connections",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if all && len(args) != 0 {
				return fmt.Errorf("connection ID and --all cannot be used together")
			}
			if all && !yes {
				return fmt.Errorf("closing all connections requires --yes")
			}
			if !all && len(args) == 0 {
				return fmt.Errorf("connection ID is required unless --all is used")
			}

			api, err := a.client()
			if err != nil {
				return err
			}
			if all {
				if err := api.CloseAllConnections(cmd.Context()); err != nil {
					return err
				}
				result := map[string]any{"operation": "close_connections", "scope": "all", "success": true}
				if a.options.json {
					return a.writeJSON(result)
				}
				fmt.Fprintln(a.out, "Closed all active connections.")
				return nil
			}

			snapshot, err := api.Connections(cmd.Context())
			if err != nil {
				return err
			}
			if _, ok := findClientConnection(snapshot.Connections, args[0]); !ok {
				return fmt.Errorf("connection %q is not active", args[0])
			}
			if err := api.CloseConnection(cmd.Context(), args[0]); err != nil {
				return err
			}
			result := map[string]any{
				"operation":     "close_connection",
				"connection_id": args[0],
				"success":       true,
			}
			if a.options.json {
				return a.writeJSON(result)
			}
			fmt.Fprintf(a.out, "Closed connection %s.\n", terminalText(args[0]))
			return nil
		},
	}
	command.Flags().BoolVar(&all, "all", false, "close all active connections")
	command.Flags().BoolVar(&yes, "yes", false, "confirm closing all active connections")
	return command
}

func buildConnectionsView(snapshot client.ConnectionsSnapshot) connectionsView {
	result := connectionsView{
		UploadTotalBytes:   snapshot.UploadTotal,
		DownloadTotalBytes: snapshot.DownloadTotal,
		MemoryBytes:        snapshot.Memory,
		Connections:        make([]connectionView, 0, len(snapshot.Connections)),
	}
	for _, connection := range snapshot.Connections {
		host := connection.Metadata.Host
		if host == "" {
			host = connection.Metadata.SniffHost
		}
		result.Connections = append(result.Connections, connectionView{
			ID:             connection.ID,
			Source:         address(connection.Metadata.SourceIP, connection.Metadata.SourcePort),
			Destination:    destinationAddress(connection.Metadata),
			Network:        connection.Metadata.Network,
			Type:           connection.Metadata.Type,
			Host:           host,
			Process:        connection.Metadata.Process,
			ProcessPath:    connection.Metadata.ProcessPath,
			Rule:           connection.Rule,
			RulePayload:    connection.RulePayload,
			Chains:         nonNilStrings(connection.Chains),
			ProviderChains: nonNilStrings(connection.ProviderChains),
			UploadBytes:    connection.Upload,
			DownloadBytes:  connection.Download,
			Start:          connection.Start,
		})
	}
	sort.Slice(result.Connections, func(i, j int) bool {
		if result.Connections[i].Start.Equal(result.Connections[j].Start) {
			return result.Connections[i].ID < result.Connections[j].ID
		}
		return result.Connections[i].Start.After(result.Connections[j].Start)
	})
	return result
}

func destinationAddress(metadata client.ConnectionMetadata) string {
	host := metadata.Host
	if host == "" {
		host = metadata.SniffHost
	}
	if host == "" {
		host = metadata.DestinationIP
	}
	if host == "" && metadata.RemoteDestination != "" {
		return metadata.RemoteDestination
	}
	return address(host, metadata.DestinationPort)
}

func address(host string, port client.Port) string {
	if host == "" {
		return "-"
	}
	if port == 0 {
		return host
	}
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}

func findConnection(connections []connectionView, id string) (connectionView, bool) {
	for _, connection := range connections {
		if connection.ID == id {
			return connection, true
		}
	}
	return connectionView{}, false
}

func findClientConnection(connections []client.Connection, id string) (client.Connection, bool) {
	for _, connection := range connections {
		if connection.ID == id {
			return connection, true
		}
	}
	return client.Connection{}, false
}

func writeConnectionDetails(out io.Writer, connection connectionView) {
	fmt.Fprintf(out, "ID: %s\n", terminalText(connection.ID))
	fmt.Fprintf(out, "Source: %s\n", terminalText(connection.Source))
	fmt.Fprintf(out, "Destination: %s\n", terminalText(connection.Destination))
	fmt.Fprintf(out, "Network: %s\n", valueOrDash(connection.Network))
	fmt.Fprintf(out, "Type: %s\n", valueOrDash(connection.Type))
	fmt.Fprintf(out, "Process: %s\n", valueOrDash(connection.Process))
	fmt.Fprintf(out, "Process path: %s\n", valueOrDash(connection.ProcessPath))
	fmt.Fprintf(out, "Rule: %s\n", valueOrDash(connection.Rule))
	fmt.Fprintf(out, "Rule payload: %s\n", valueOrDash(connection.RulePayload))
	fmt.Fprintf(out, "Chain: %s\n", joinOrDash(connection.Chains))
	fmt.Fprintf(out, "Provider chain: %s\n", joinOrDash(connection.ProviderChains))
	fmt.Fprintf(out, "Upload: %s\n", formatBytes(connection.UploadBytes))
	fmt.Fprintf(out, "Download: %s\n", formatBytes(connection.DownloadBytes))
	fmt.Fprintf(out, "Started: %s\n", formatTime(connection.Start))
}

func (a *app) newProviderCommand() *cobra.Command {
	provider := &cobra.Command{
		Use:   "provider",
		Short: "Inspect and operate proxy providers",
	}
	provider.AddCommand(
		a.newProviderListCommand(),
		a.newProviderShowCommand(),
		a.newProviderUpdateCommand(),
		a.newProviderHealthCheckCommand(),
	)
	return provider
}

func (a *app) newProviderListCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List proxy providers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			api, err := a.client()
			if err != nil {
				return err
			}
			providers, err := api.Providers(cmd.Context())
			if err != nil {
				return err
			}
			result := sortedProviders(providers)
			if a.options.json {
				return a.writeJSON(result)
			}
			if len(result) == 0 {
				fmt.Fprintln(a.out, "No proxy providers.")
				return nil
			}
			table := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(table, "NAME\tTYPE\tVEHICLE\tPROXIES\tUPDATED\tTEST URL\tSUBSCRIPTION")
			for _, provider := range result {
				fmt.Fprintf(
					table,
					"%s\t%s\t%s\t%d\t%s\t%s\t%s\n",
					terminalText(provider.Name),
					valueOrDash(provider.Type),
					valueOrDash(provider.VehicleType),
					len(provider.Proxies),
					formatOptionalTime(provider.UpdatedAt),
					valueOrDash(provider.TestURL),
					formatSubscription(provider.SubscriptionInfo),
				)
			}
			return table.Flush()
		},
	}
}

func (a *app) newProviderShowCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "show <name>",
		Short: "Show one proxy provider",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := a.client()
			if err != nil {
				return err
			}
			provider, err := api.Provider(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if provider.Name == "" {
				provider.Name = args[0]
			}
			if provider.Proxies == nil {
				provider.Proxies = make([]client.Proxy, 0)
			}
			if a.options.json {
				return a.writeJSON(provider)
			}
			writeProviderDetails(a.out, provider)
			return nil
		},
	}
}

func (a *app) newProviderUpdateCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "update <name>",
		Short: "Update one proxy provider",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := a.client()
			if err != nil {
				return err
			}
			if err := api.UpdateProvider(cmd.Context(), args[0]); err != nil {
				return err
			}
			result := map[string]any{"operation": "update_provider", "provider": args[0], "success": true}
			if a.options.json {
				return a.writeJSON(result)
			}
			fmt.Fprintf(a.out, "Updated provider %s.\n", terminalText(args[0]))
			return nil
		},
	}
}

func (a *app) newProviderHealthCheckCommand() *cobra.Command {
	return &cobra.Command{
		Use:     "healthcheck <name>",
		Aliases: []string{"health-check"},
		Short:   "Trigger a health check for one proxy provider",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			api, err := a.client()
			if err != nil {
				return err
			}
			if err := api.HealthCheckProvider(cmd.Context(), args[0]); err != nil {
				return err
			}
			result := map[string]any{
				"operation": "healthcheck_provider",
				"provider":  args[0],
				"success":   true,
			}
			if a.options.json {
				return a.writeJSON(result)
			}
			fmt.Fprintf(a.out, "Triggered health check for provider %s.\n", terminalText(args[0]))
			return nil
		},
	}
}

func (a *app) newRuleCommand() *cobra.Command {
	rule := &cobra.Command{Use: "rule", Short: "Inspect active routing rules"}
	rule.AddCommand(a.newRuleListCommand(), a.newRuleShowCommand())
	return rule
}

func (a *app) newRuleListCommand() *cobra.Command {
	var ruleType string
	var proxy string
	var enabled bool
	var disabled bool
	var limit int
	command := &cobra.Command{
		Use:   "list",
		Short: "List active routing rules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if enabled && disabled {
				return fmt.Errorf("--enabled and --disabled are mutually exclusive")
			}
			if limit < 0 {
				return fmt.Errorf("--limit must be zero or greater")
			}
			api, err := a.client()
			if err != nil {
				return err
			}
			rules, err := api.Rules(cmd.Context())
			if err != nil {
				return err
			}
			filtered := make([]client.Rule, 0, len(rules))
			for _, rule := range rules {
				if ruleType != "" && !strings.EqualFold(rule.Type, ruleType) {
					continue
				}
				if proxy != "" && rule.Proxy != proxy {
					continue
				}
				isDisabled := rule.Extra != nil && rule.Extra.Disabled
				if enabled && isDisabled || disabled && !isDisabled {
					continue
				}
				filtered = append(filtered, rule)
				if limit > 0 && len(filtered) == limit {
					break
				}
			}
			if a.options.json {
				return a.writeJSON(filtered)
			}
			if len(filtered) == 0 {
				fmt.Fprintln(a.out, "No matching rules.")
				return nil
			}
			table := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(table, "INDEX\tTYPE\tPAYLOAD\tPROXY\tSTATE\tHITS")
			for _, rule := range filtered {
				state := "enabled"
				var hits uint64
				if rule.Extra != nil {
					hits = rule.Extra.HitCount
					if rule.Extra.Disabled {
						state = "disabled"
					}
				}
				fmt.Fprintf(
					table,
					"%d\t%s\t%s\t%s\t%s\t%d\n",
					rule.Index,
					terminalText(rule.Type),
					terminalText(rule.Payload),
					terminalText(rule.Proxy),
					state,
					hits,
				)
			}
			return table.Flush()
		},
	}
	command.Flags().StringVar(&ruleType, "type", "", "filter by rule type (case-insensitive)")
	command.Flags().StringVar(&proxy, "proxy", "", "filter by exact proxy name")
	command.Flags().BoolVar(&enabled, "enabled", false, "show only enabled rules")
	command.Flags().BoolVar(&disabled, "disabled", false, "show only disabled rules")
	command.Flags().IntVar(&limit, "limit", 0, "maximum results (zero means unlimited)")
	return command
}

func (a *app) newRuleShowCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "show <index>",
		Short: "Show one active routing rule",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			parsed, err := strconv.ParseUint(args[0], 10, 31)
			if err != nil {
				return fmt.Errorf("invalid rule index %q: expected a non-negative integer", args[0])
			}
			index := int(parsed)
			api, err := a.client()
			if err != nil {
				return err
			}
			rules, err := api.Rules(cmd.Context())
			if err != nil {
				return err
			}
			for _, rule := range rules {
				if rule.Index != index {
					continue
				}
				if a.options.json {
					return a.writeJSON(rule)
				}
				writeRuleDetails(a.out, rule)
				return nil
			}
			return fmt.Errorf("rule index %d is not active", index)
		},
	}
}

func writeRuleDetails(out io.Writer, rule client.Rule) {
	state := "enabled"
	var hitCount uint64
	var missCount uint64
	var hitAt time.Time
	var missAt time.Time
	if rule.Extra != nil {
		hitCount = rule.Extra.HitCount
		missCount = rule.Extra.MissCount
		hitAt = rule.Extra.HitAt
		missAt = rule.Extra.MissAt
		if rule.Extra.Disabled {
			state = "disabled"
		}
	}
	fmt.Fprintf(out, "Index: %d\n", rule.Index)
	fmt.Fprintf(out, "Type: %s\n", terminalText(rule.Type))
	fmt.Fprintf(out, "Payload: %s\n", terminalText(rule.Payload))
	fmt.Fprintf(out, "Proxy: %s\n", terminalText(rule.Proxy))
	fmt.Fprintf(out, "Size: %d\n", rule.Size)
	fmt.Fprintf(out, "State: %s\n", state)
	fmt.Fprintf(out, "Hits: %d\n", hitCount)
	fmt.Fprintf(out, "Last hit: %s\n", formatTime(hitAt))
	fmt.Fprintf(out, "Misses: %d\n", missCount)
	fmt.Fprintf(out, "Last miss: %s\n", formatTime(missAt))
}

type dnsQuestionView struct {
	Name  string `json:"name"`
	Type  uint16 `json:"type"`
	Class uint16 `json:"class"`
}

type dnsRecordView struct {
	Name string `json:"name"`
	Type uint16 `json:"type"`
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
}

type dnsResponseView struct {
	Status     int               `json:"status"`
	Question   []dnsQuestionView `json:"question"`
	Truncated  bool              `json:"truncated"`
	Recursive  bool              `json:"recursion_desired"`
	Available  bool              `json:"recursion_available"`
	Authentic  bool              `json:"authenticated_data"`
	Checking   bool              `json:"checking_disabled"`
	Answer     []dnsRecordView   `json:"answer"`
	Authority  []dnsRecordView   `json:"authority"`
	Additional []dnsRecordView   `json:"additional"`
}

func (a *app) newDNSCommand() *cobra.Command {
	dns := &cobra.Command{Use: "dns", Short: "Query through Mihomo's DNS resolver"}
	dns.AddCommand(a.newDNSQueryCommand())
	return dns
}

func (a *app) newDNSQueryCommand() *cobra.Command {
	var queryType string
	command := &cobra.Command{
		Use:   "query <name>",
		Short: "Resolve a DNS name",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if name == "" {
				return fmt.Errorf("DNS name must not be empty")
			}
			queryType = strings.ToUpper(strings.TrimSpace(queryType))
			if queryType == "" {
				return fmt.Errorf("--type must not be empty")
			}
			api, err := a.client()
			if err != nil {
				return err
			}
			response, err := api.DNSQuery(cmd.Context(), name, queryType)
			if err != nil {
				return err
			}
			view := buildDNSResponseView(response)
			if a.options.json {
				return a.writeJSON(view)
			}
			writeDNSResponse(a.out, view)
			return nil
		},
	}
	command.Flags().StringVar(&queryType, "type", "A", "DNS query type")
	return command
}

func buildDNSResponseView(response client.DNSResponse) dnsResponseView {
	view := dnsResponseView{
		Status: response.Status, Truncated: response.Truncated, Recursive: response.Recursive,
		Available: response.Available, Authentic: response.Authentic, Checking: response.Checking,
		Question:   make([]dnsQuestionView, 0, len(response.Question)),
		Answer:     make([]dnsRecordView, 0, len(response.Answer)),
		Authority:  make([]dnsRecordView, 0, len(response.Authority)),
		Additional: make([]dnsRecordView, 0, len(response.Additional)),
	}
	for _, question := range response.Question {
		view.Question = append(view.Question, dnsQuestionView{Name: question.Name, Type: question.QType, Class: question.Class})
	}
	convert := func(records []client.DNSRecord) []dnsRecordView {
		result := make([]dnsRecordView, 0, len(records))
		for _, record := range records {
			result = append(result, dnsRecordView{Name: record.Name, Type: record.Type, TTL: record.TTL, Data: record.Data})
		}
		return result
	}
	view.Answer = convert(response.Answer)
	view.Authority = convert(response.Authority)
	view.Additional = convert(response.Additional)
	return view
}

func writeDNSResponse(out io.Writer, response dnsResponseView) {
	fmt.Fprintf(out, "Status: %d\n", response.Status)
	for _, question := range response.Question {
		fmt.Fprintf(out, "Question: %s TYPE%d CLASS%d\n", terminalText(question.Name), question.Type, question.Class)
	}
	writeDNSRecords(out, "Answer", response.Answer)
	writeDNSRecords(out, "Authority", response.Authority)
	writeDNSRecords(out, "Additional", response.Additional)
	if response.Truncated {
		fmt.Fprintln(out, "Truncated: true")
	}
}

func writeDNSRecords(out io.Writer, label string, records []dnsRecordView) {
	for _, record := range records {
		fmt.Fprintf(
			out,
			"%s: %s %d TYPE%d %s\n",
			label,
			terminalText(record.Name),
			record.TTL,
			record.Type,
			terminalText(record.Data),
		)
	}
}

type trafficSampleView struct {
	ObservedAt time.Time `json:"observed_at"`
	Up         int64     `json:"up"`
	Down       int64     `json:"down"`
	UpTotal    int64     `json:"up_total"`
	DownTotal  int64     `json:"down_total"`
}

type memorySampleView struct {
	ObservedAt time.Time `json:"observed_at"`
	InUse      uint64    `json:"in_use"`
	OSLimit    uint64    `json:"os_limit"`
}

func (a *app) newTrafficCommand() *cobra.Command {
	var watch bool
	var idleTimeout time.Duration
	command := &cobra.Command{
		Use:   "traffic",
		Short: "Show live Mihomo traffic statistics",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if idleTimeout <= 0 {
				return fmt.Errorf("--idle-timeout must be greater than zero")
			}
			api, err := a.client()
			if err != nil {
				return err
			}
			if !watch {
				sample, err := api.TrafficSnapshot(cmd.Context())
				if err != nil {
					return err
				}
				return a.writeTrafficSample(sample, false)
			}
			err = api.StreamTraffic(cmd.Context(), idleTimeout, func(sample client.Traffic) error {
				return a.writeTrafficSample(sample, true)
			})
			return normalizeStreamExit(cmd.Context(), err)
		},
	}
	command.Flags().BoolVar(&watch, "watch", false, "continue until interrupted")
	command.Flags().DurationVar(&idleTimeout, "idle-timeout", defaultIdleTimeout, "fail when no sample arrives within this duration")
	return command
}

func (a *app) writeTrafficSample(sample client.Traffic, stream bool) error {
	view := trafficSampleView{ObservedAt: time.Now().UTC(), Up: sample.Up, Down: sample.Down, UpTotal: sample.UpTotal, DownTotal: sample.DownTotal}
	if a.options.json {
		if stream {
			return json.NewEncoder(a.out).Encode(view)
		}
		return a.writeJSON(view)
	}
	fmt.Fprintf(
		a.out,
		"%s up=%s/s down=%s/s up_total=%s down_total=%s\n",
		view.ObservedAt.Format(time.RFC3339),
		formatBytes(view.Up),
		formatBytes(view.Down),
		formatBytes(view.UpTotal),
		formatBytes(view.DownTotal),
	)
	return nil
}

func (a *app) newMemoryCommand() *cobra.Command {
	var watch bool
	var idleTimeout time.Duration
	command := &cobra.Command{
		Use:   "memory",
		Short: "Show live Mihomo memory statistics",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if idleTimeout <= 0 {
				return fmt.Errorf("--idle-timeout must be greater than zero")
			}
			api, err := a.client()
			if err != nil {
				return err
			}
			if !watch {
				sample, err := api.MemorySnapshot(cmd.Context())
				if err != nil {
					return err
				}
				return a.writeMemorySample(sample, false)
			}
			err = api.StreamMemory(cmd.Context(), idleTimeout, func(sample client.Memory) error {
				return a.writeMemorySample(sample, true)
			})
			return normalizeStreamExit(cmd.Context(), err)
		},
	}
	command.Flags().BoolVar(&watch, "watch", false, "continue until interrupted")
	command.Flags().DurationVar(&idleTimeout, "idle-timeout", defaultIdleTimeout, "fail when no sample arrives within this duration")
	return command
}

func (a *app) writeMemorySample(sample client.Memory, stream bool) error {
	view := memorySampleView{ObservedAt: time.Now().UTC(), InUse: sample.InUse, OSLimit: sample.OSLimit}
	if a.options.json {
		if stream {
			return json.NewEncoder(a.out).Encode(view)
		}
		return a.writeJSON(view)
	}
	fmt.Fprintf(
		a.out,
		"%s in_use=%s os_limit=%s\n",
		view.ObservedAt.Format(time.RFC3339),
		formatUnsignedBytes(view.InUse),
		formatUnsignedBytes(view.OSLimit),
	)
	return nil
}

func normalizeStreamExit(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) && ctx.Err() != nil {
		return nil
	}
	return err
}

func sortedProviders(providers map[string]client.Provider) []client.Provider {
	result := make([]client.Provider, 0, len(providers))
	for name, provider := range providers {
		if provider.Name == "" {
			provider.Name = name
		}
		if provider.Proxies == nil {
			provider.Proxies = make([]client.Proxy, 0)
		}
		result = append(result, provider)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}

func writeProviderDetails(out io.Writer, provider client.Provider) {
	fmt.Fprintf(out, "Name: %s\n", terminalText(provider.Name))
	fmt.Fprintf(out, "Type: %s\n", valueOrDash(provider.Type))
	fmt.Fprintf(out, "Vehicle: %s\n", valueOrDash(provider.VehicleType))
	fmt.Fprintf(out, "Proxies: %d\n", len(provider.Proxies))
	fmt.Fprintf(out, "Updated: %s\n", formatOptionalTime(provider.UpdatedAt))
	fmt.Fprintf(out, "Test URL: %s\n", valueOrDash(provider.TestURL))
	fmt.Fprintf(out, "Expected status: %s\n", valueOrDash(provider.ExpectedStatus))
	fmt.Fprintf(out, "Subscription: %s\n", formatSubscription(provider.SubscriptionInfo))
	if len(provider.Proxies) > 0 {
		names := make([]string, 0, len(provider.Proxies))
		for _, proxy := range provider.Proxies {
			names = append(names, proxy.Name)
		}
		sort.Strings(names)
		for index := range names {
			names[index] = terminalText(names[index])
		}
		fmt.Fprintf(out, "Proxy names: %s\n", strings.Join(names, ", "))
	}
}

func formatSubscription(info *client.SubscriptionInfo) string {
	if info == nil {
		return "-"
	}
	used := info.Upload + info.Download
	if info.Total <= 0 {
		return fmt.Sprintf("%s used", formatBytes(used))
	}
	return fmt.Sprintf("%s / %s", formatBytes(used), formatBytes(info.Total))
}

func formatBytes(value int64) string {
	const unit = int64(1024)
	if value < unit {
		return fmt.Sprintf("%d B", value)
	}
	divisor := unit
	exponent := 0
	for reduced := value / unit; reduced >= unit && exponent < 5; reduced /= unit {
		divisor *= unit
		exponent++
	}
	return fmt.Sprintf("%.1f %ciB", float64(value)/float64(divisor), "KMGTPE"[exponent])
}

func formatUnsignedBytes(value uint64) string {
	const unit = uint64(1024)
	if value < unit {
		return fmt.Sprintf("%d B", value)
	}
	divisor := unit
	exponent := 0
	for reduced := value / unit; reduced >= unit && exponent < 5; reduced /= unit {
		divisor *= unit
		exponent++
	}
	return fmt.Sprintf("%.1f %ciB", float64(value)/float64(divisor), "KMGTPE"[exponent])
}

func formatTime(value time.Time) string {
	if value.IsZero() {
		return "-"
	}
	return value.Local().Format(time.RFC3339)
}

func formatOptionalTime(value *time.Time) string {
	if value == nil {
		return "-"
	}
	return formatTime(*value)
}

func valueOrDash(value string) string {
	if value == "" {
		return "-"
	}
	return terminalText(value)
}

func joinOrDash(values []string) string {
	if len(values) == 0 {
		return "-"
	}
	safe := make([]string, 0, len(values))
	for _, value := range values {
		safe = append(safe, terminalText(value))
	}
	return strings.Join(safe, " -> ")
}

func terminalText(value string) string {
	var builder strings.Builder
	lastSpace := false
	for _, r := range value {
		if r == '\n' || r == '\r' || r == '\t' {
			if !lastSpace {
				builder.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		if unicode.IsControl(r) || isBidiControl(r) {
			continue
		}
		builder.WriteRune(r)
		lastSpace = r == ' '
	}
	return strings.TrimSpace(builder.String())
}

func isBidiControl(r rune) bool {
	return r == '\u061c' || r == '\u200e' || r == '\u200f' ||
		(r >= '\u202a' && r <= '\u202e') || (r >= '\u2066' && r <= '\u2069')
}

func nonNilStrings(values []string) []string {
	if values == nil {
		return make([]string, 0)
	}
	return values
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func isLoopbackEndpoint(endpoint string) bool {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return false
	}
	host := parsed.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
