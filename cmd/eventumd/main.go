package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WillBeebe/eventum/adapter/nectere"
	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/supervisor"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), shutdownSignals()...)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil))
}

type daemonHooks struct {
	watchPort   nectere.WatchPort
	tokenReload func() error
	clock       contract.Clock
	readyCh     chan<- string
}

type daemonConfig struct {
	dbPath       string
	watchURL     string
	watchURLFile string
	tokenFile    string
	socketPath   string
	interval     time.Duration
	shadowMode   bool
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, hooks *daemonHooks) int {
	cfg, err := parseFlags(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}

	var clk contract.Clock
	if hooks != nil && hooks.clock != nil {
		clk = hooks.clock
	}

	var watchPort nectere.WatchPort
	var reloadFn func() error
	if hooks != nil && hooks.watchPort != nil {
		watchPort = hooks.watchPort
		reloadFn = hooks.tokenReload
	} else {
		httpPort, perr := nectere.NewHTTPWatchPort(nectere.HTTPWatchPortConfig{
			BaseURL:   cfg.watchURL,
			URLFile:   cfg.watchURLFile,
			TokenFile: cfg.tokenFile,
		})
		if perr != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", perr)
			return 1
		}
		watchPort = httpPort
		reloadFn = httpPort.ReloadToken
	}

	st, err := supervisor.OpenStore(ctx, cfg.dbPath, supervisor.StoreOptions{
		Clock:                clk,
		ShadowMode:           cfg.shadowMode,
		ApplyShadowOnStartup: true,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer func() {
		_ = st.Close()
	}()

	supCfg := supervisor.DefaultConfig()
	supCfg.DBPath = cfg.dbPath
	supCfg.WatchPort = watchPort
	supCfg.Clock = clk
	supCfg.ShadowMode = cfg.shadowMode
	supCfg.ApplyShadowOnStartup = true
	supCfg.Interval = cfg.interval

	rec, err := supervisor.NewReconciler(st, supCfg)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	srv, err := supervisor.ListenUnix(st, cfg.socketPath, clk)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()

	stopHUP := startSIGHUPReloader(runCtx, reloadFn, stderr)
	defer stopHUP()

	readyPayload, _ := json.Marshal(map[string]any{
		"status":      "serving",
		"socket":      srv.Addr(),
		"db":          st.Path(),
		"lease_epoch": st.LeaseEpoch(),
		"shadow_mode": cfg.shadowMode,
		"interval":    cfg.interval.String(),
	})
	_, _ = stdout.Write(append(readyPayload, '\n'))

	if hooks != nil && hooks.readyCh != nil {
		hooks.readyCh <- srv.Addr()
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := rec.Run(runCtx); err != nil && runCtx.Err() == nil {
			errCh <- err
			runCancel()
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := srv.Serve(runCtx); err != nil && runCtx.Err() == nil {
			errCh <- err
			runCancel()
		}
	}()

	wg.Wait()
	close(errCh)

	for e := range errCh {
		if e != nil {
			_, _ = fmt.Fprintf(stderr, "error: %v\n", e)
			return 1
		}
	}
	return 0
}

func parseFlags(args []string) (daemonConfig, error) {
	fs := flag.NewFlagSet("eventumd", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	defaultDB, dbErr := supervisor.DefaultDBPath()
	if envDB := strings.TrimSpace(os.Getenv("EVENTUMD_DB")); envDB != "" {
		defaultDB = envDB
		dbErr = nil
	}
	defaultWatchURL := strings.TrimSpace(os.Getenv("EVENTUMD_WATCH_URL"))
	defaultWatchURLFile := strings.TrimSpace(os.Getenv("EVENTUMD_WATCH_URL_FILE"))
	defaultTokenFile := strings.TrimSpace(os.Getenv("EVENTUMD_TOKEN_FILE"))
	defaultSocket := supervisor.DefaultSocketPath()
	if envSock := strings.TrimSpace(os.Getenv("EVENTUMD_SOCKET")); envSock != "" {
		defaultSocket = envSock
	}
	defaultInterval := supervisor.DefaultTickInterval
	if envInt := strings.TrimSpace(os.Getenv("EVENTUMD_INTERVAL")); envInt != "" {
		if parsed, err := time.ParseDuration(envInt); err == nil && parsed > 0 {
			defaultInterval = parsed
		}
	}
	defaultShadow := true
	if envShadow := strings.TrimSpace(os.Getenv("EVENTUMD_SHADOW")); envShadow != "" {
		if b, err := strconv.ParseBool(envShadow); err == nil {
			defaultShadow = b
		}
	}

	dbPath := fs.String("db", defaultDB, "supervisor SQLite WAL database path")
	watchURL := fs.String("watch-url", defaultWatchURL, "loopback-only Nectere WatchPort base URL")
	watchURLFile := fs.String("watch-url-file", defaultWatchURLFile, "path to 0600 token-free supervisor.url file (never runtime.json)")
	tokenFile := fs.String("token-file", defaultTokenFile, "path to 0600 supervisor_token file (never runtime.json)")
	socketPath := fs.String("socket", defaultSocket, "owner-only Unix domain control socket path")
	interval := fs.Duration("interval", defaultInterval, "reconciliation tick interval")
	shadowFlag := fs.Bool("shadow", defaultShadow, "run in observation-only shadow mode (zero WatchPort mutations)")
	activeFlag := fs.Bool("active", false, "enable active remediation mode (sets shadow=false)")

	if err := fs.Parse(args); err != nil {
		return daemonConfig{}, err
	}

	setFlags := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		setFlags[f.Name] = true
	})

	shadowMode := *shadowFlag
	if setFlags["active"] && *activeFlag {
		if setFlags["shadow"] && *shadowFlag {
			return daemonConfig{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				"--shadow=true and --active are mutually exclusive")
		}
		shadowMode = false
	}

	if strings.TrimSpace(*dbPath) == "" {
		if dbErr != nil {
			return daemonConfig{}, dbErr
		}
		return daemonConfig{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--db is required")
	}
	if strings.TrimSpace(*socketPath) == "" {
		return daemonConfig{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--socket is required")
	}
	if *interval <= 0 {
		return daemonConfig{}, contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidDuration, "--interval must be > 0")
	}

	return daemonConfig{
		dbPath:       strings.TrimSpace(*dbPath),
		watchURL:     strings.TrimSpace(*watchURL),
		watchURLFile: strings.TrimSpace(*watchURLFile),
		tokenFile:    strings.TrimSpace(*tokenFile),
		socketPath:   strings.TrimSpace(*socketPath),
		interval:     *interval,
		shadowMode:   shadowMode,
	}, nil
}
