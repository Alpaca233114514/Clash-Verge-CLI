package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Alpaca233114514/Clash-Verge-CLI/internal/client"
	"github.com/spf13/cobra"
)

const (
	defaultEndpoint = "http://127.0.0.1:9090"
	defaultTestURL  = "https://www.gstatic.com/generate_204"
)

type options struct {
	endpoint string
	secret   string
	json     bool
	timeout  time.Duration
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
		secret:   os.Getenv("CVCTL_SECRET"),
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
	root.PersistentFlags().StringVar(&opts.secret, "secret", opts.secret, "Mihomo API secret")
	root.PersistentFlags().BoolVar(&opts.json, "json", false, "emit JSON")
	root.PersistentFlags().DurationVar(&opts.timeout, "request-timeout", opts.timeout, "HTTP request timeout")

	root.AddCommand(
		application.newDoctorCommand(),
		application.newStatusCommand(),
		application.newModeCommand(),
		application.newProxyCommand(),
	)
	return root
}

func envOrDefault(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}

func (a *app) client() (*client.Client, error) {
	if a.options.timeout <= 0 {
		return nil, fmt.Errorf("--request-timeout must be greater than zero")
	}
	return client.New(
		a.options.endpoint,
		a.options.secret,
		&http.Client{Timeout: a.options.timeout},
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
				Endpoint  string `json:"endpoint"`
				Reachable bool   `json:"reachable"`
				Loopback  bool   `json:"loopback"`
				Version   string `json:"version"`
			}{
				Endpoint:  api.Endpoint(),
				Reachable: true,
				Loopback:  isLoopbackEndpoint(api.Endpoint()),
				Version:   version.Version,
			}
			if a.options.json {
				return a.writeJSON(result)
			}

			fmt.Fprintf(a.out, "API reachable: yes\nEndpoint: %s\nVersion: %s\n", result.Endpoint, result.Version)
			if !result.Loopback {
				fmt.Fprintln(a.out, "Warning: controller endpoint is not loopback; use HTTPS and a strong secret.")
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
			version, err := api.Version(cmd.Context())
			if err != nil {
				return err
			}
			config, err := api.Config(cmd.Context())
			if err != nil {
				return err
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

			fmt.Fprintf(a.out, "Endpoint: %s\nVersion: %s\nMode: %s\n", result.Endpoint, version.Version, config.Mode)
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
				fmt.Fprintln(a.out, config.Mode)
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
				fmt.Fprintf(table, "%s\t%s\t%s\t%d\n", group.Name, group.Type, group.Current, len(group.Choices))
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
			fmt.Fprintln(a.out, proxy.Now)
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
			fmt.Fprintf(a.out, "%s -> %s\n", args[0], args[1])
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
			fmt.Fprintf(a.out, "%s: %d ms\n", args[0], delay.Delay)
			return nil
		},
	}
	command.Flags().StringVar(&testURL, "url", defaultTestURL, "latency test URL")
	command.Flags().IntVar(&timeoutMS, "timeout-ms", 5000, "latency test timeout in milliseconds")
	return command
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
