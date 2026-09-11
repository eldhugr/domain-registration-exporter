// domain-registration-exporter is a Prometheus exporter for domain
// registration health: registry (EPP) status codes, expiry, registrar and
// parent-zone delegation, probed over RDAP, WHOIS and DNS.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/alecthomas/kong"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	versioncollector "github.com/prometheus/client_golang/prometheus/collectors/version"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/common/promslog"
	"github.com/prometheus/common/version"
	"github.com/prometheus/exporter-toolkit/web"

	"github.com/eldhugr/domain-registration-exporter/internal/config"
	"github.com/eldhugr/domain-registration-exporter/internal/prober"
)

const exporterName = "domain_registration_exporter"

type cli struct {
	ConfigFile    string        `name:"config.file" help:"Path to the configuration file. When empty, a single built-in module named \"default\" is used." type:"path" group:"Probing:"`
	ConfigCheck   bool          `name:"config.check" help:"Validate the configuration and exit." group:"Probing:"`
	CacheTTL      time.Duration `name:"cache.ttl" default:"5m" help:"How long successful probe results are cached to shield registries from frequent scrapes. 0 disables caching." group:"Probing:"`
	TimeoutOffset float64       `name:"probe.timeout-offset" default:"0.5" help:"Seconds to subtract from the scrape timeout announced by Prometheus." group:"Probing:"`

	ListenAddress []string `name:"web.listen-address" default:":10053" help:"Addresses to listen on for HTTP requests." group:"Web:"`
	WebConfigFile string   `name:"web.config.file" help:"Path to an exporter-toolkit web configuration file enabling TLS or basic authentication." type:"path" group:"Web:"`

	LogLevel  string `name:"log.level" default:"info" enum:"debug,info,warn,error" help:"Log level (${enum})." group:"Logging:"`
	LogFormat string `name:"log.format" default:"logfmt" enum:"logfmt,json" help:"Log format (${enum})." group:"Logging:"`

	Version kong.VersionFlag `help:"Print version information and exit."`
}

func main() {
	var flags cli
	kong.Parse(&flags,
		kong.Name("domain-registration-exporter"),
		kong.Description("Prometheus exporter for domain registration health: registry (EPP) status codes, expiry, registrar and parent-zone delegation, probed over RDAP, WHOIS and DNS."),
		kong.UsageOnError(),
		kong.Vars{"version": version.Print(exporterName)},
	)

	logger := newLogger(flags.LogLevel, flags.LogFormat)

	cfg, err := config.Load(flags.ConfigFile)
	if err != nil {
		logger.Error("failed to load configuration", "err", err)
		os.Exit(1)
	}
	if flags.ConfigCheck {
		fmt.Printf("configuration ok: %d module(s)\n", len(cfg.Modules))
		return
	}

	logger.Info("starting "+exporterName, "version", version.Info())
	logger.Info("loaded configuration", "modules", len(cfg.Modules), "cache_ttl", flags.CacheTTL.String())

	registry := prometheus.NewRegistry()
	registry.MustRegister(
		versioncollector.NewCollector(exporterName),
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
	)
	userAgent := fmt.Sprintf("domain-registration-exporter/%s (+https://github.com/eldhugr/domain-registration-exporter)", version.Version)
	p := prober.New(cfg, userAgent, flags.TimeoutOffset, flags.CacheTTL, logger, registry)

	landingPage, err := web.NewLandingPage(web.LandingConfig{
		Name:        "Domain Registration Exporter",
		Description: "Prometheus exporter for domain registration health: EPP status codes, expiry, registrar and parent-zone delegation.",
		Version:     version.Info(),
		Links: []web.LandingLinks{
			{Address: "/metrics", Text: "Metrics"},
			{Address: "/probe?target=example.com", Text: "Probe example.com"},
		},
	})
	if err != nil {
		logger.Error("failed to create landing page", "err", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("/probe", p.Handler)
	mux.HandleFunc("/-/healthy", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintln(w, "Healthy.")
	})
	mux.HandleFunc("/-/ready", func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintln(w, "Ready.")
	})
	mux.Handle("/", landingPage)

	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	systemdSocket := false
	toolkitFlags := &web.FlagConfig{
		WebListenAddresses: &flags.ListenAddress,
		WebSystemdSocket:   &systemdSocket,
		WebConfigFile:      &flags.WebConfigFile,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	serveErr := make(chan error, 1)
	go func() { serveErr <- web.ListenAndServe(server, toolkitFlags, logger) }()

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server stopped", "err", err)
			os.Exit(1)
		}
	case <-ctx.Done():
		logger.Info("received shutdown signal")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "err", err)
			os.Exit(1)
		}
	}
	logger.Info("exporter stopped")
}

func newLogger(level, format string) *slog.Logger {
	promslogConfig := &promslog.Config{Level: promslog.NewLevel(), Format: promslog.NewFormat()}
	_ = promslogConfig.Level.Set(level)
	_ = promslogConfig.Format.Set(format)
	return promslog.New(promslogConfig)
}
