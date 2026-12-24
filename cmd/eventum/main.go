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
	"strings"
	"syscall"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/authz"
	"github.com/WillBeebe/eventum/internal/dispatch"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/registry"
	"github.com/WillBeebe/eventum/internal/router"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr, nil))
}

type serveHooks struct {
	executors        dispatch.ExecutorResolver
	guard            contract.GuardPort
	claims           contract.ClaimPort
	graphs           map[string]contract.GraphRef
	clock            contract.Clock
	diskFreeFn       func(path string) (uint64, error)
	minDiskFreeBytes uint64
	maxJournalBytes  int64
	readyCh          chan<- string
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer, hooks *serveHooks) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	sub := args[0]
	rest := args[1:]

	var err error
	switch sub {
	case "validate":
		err = cmdValidate(rest, stdout)
	case "simulate":
		err = cmdSimulate(ctx, rest, stdout)
	case "plan":
		err = cmdPlan(ctx, rest, stdout)
	case "serve":
		err = cmdServe(ctx, rest, stdout, hooks)
	case "publish":
		err = cmdPublish(ctx, rest, stdout)
	case "pause":
		err = cmdAdminToggle(ctx, rest, true, stdout)
	case "resume":
		err = cmdAdminToggle(ctx, rest, false, stdout)
	case "status":
		err = cmdStatus(ctx, rest, stdout)
	case "metrics":
		err = cmdMetrics(ctx, rest, stdout)
	case "explain":
		err = cmdExplain(ctx, rest, stdout)
	case "cancel":
		err = cmdCancel(ctx, rest, stdout)
	case "dead":
		err = cmdDead(ctx, rest, stdout)
	case "redrive":
		err = cmdRedrive(ctx, rest, stdout)
	case "resolve":
		err = cmdResolve(ctx, rest, stdout)
	case "backfill":
		err = cmdBackfill(ctx, rest, stdout)
	case "replay":
		err = cmdReplay(ctx, rest, stdout)
	case "backup":
		err = cmdBackup(ctx, rest, stdout)
	case "restore":
		err = cmdRestore(ctx, rest, stdout)
	case "export-handles":
		err = cmdExportHandles(ctx, rest, stdout)
	case "supervisor":
		err = cmdSupervisor(ctx, rest, stdout)
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	default:
		printUsage(stderr)
		_, _ = fmt.Fprintf(stderr, "unknown subcommand %q\n", sub)
		return 2
	}

	if err != nil {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	return 0
}

func printUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, "usage: eventum <validate|simulate|plan|serve|publish|pause|resume|status|metrics|explain|cancel|dead list|redrive|resolve|backfill|replay|backup|restore|export-handles|supervisor> [flags]")
}

func cmdValidate(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	regPath := fs.String("registry", "examples/registry.json", "registry JSON file")
	offline := fs.Bool("offline", true, "validate offline without host bindings")
	bindingsPath := fs.String("bindings", "", "optional host bindings JSON file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rawReg, err := readBoundedNonSymlinkFile(*regPath, 1<<20)
	if err != nil {
		return err
	}
	var bindings *registry.HostBindings
	if *bindingsPath != "" || !*offline {
		b := &registry.HostBindings{}
		if *bindingsPath != "" {
			rawB, berr := readBoundedNonSymlinkFile(*bindingsPath, 1<<20)
			if berr != nil {
				return berr
			}
			if uerr := json.Unmarshal(rawB, b); uerr != nil {
				return uerr
			}
		}
		bindings = b
	}
	rep, _, verr := engine.ValidateRegistry(rawReg, bindings, nil)
	if jerr := writeJSONLine(stdout, rep); jerr != nil {
		return jerr
	}
	return verr
}

func cmdSimulate(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("simulate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	regPath := fs.String("registry", "examples/registry.json", "registry JSON file")
	casesPath := fs.String("cases", "examples/scenarios.json", "scenarios JSON file")
	caseID := fs.String("case", "", "optional single scenario case ID")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rawReg, err := readBoundedNonSymlinkFile(*regPath, 1<<20)
	if err != nil {
		return err
	}
	rawCases, err := readBoundedNonSymlinkFile(*casesPath, 2<<20)
	if err != nil {
		return err
	}
	var caseIDs []string
	if strings.TrimSpace(*caseID) != "" {
		caseIDs = []string{strings.TrimSpace(*caseID)}
	}
	results, traces, err := engine.Simulate(ctx, rawReg, rawCases, caseIDs...)
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, map[string]any{
		"results": results,
		"traces":  traces,
	})
}

func cmdPlan(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("plan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", "", "optional daemon Unix socket path for live read-only plan")
	regPath := fs.String("registry", "examples/registry.json", "registry JSON file (offline mode)")
	bindingsPath := fs.String("bindings", "", "optional host bindings JSON file (offline mode)")
	graphID := fs.String("graph", "", "graph ID to plan")
	graphFile := fs.String("graph-file", "", "local Vestigium graph JSON file (offline mode)")
	atStr := fs.String("at", "", "explicit UTC RFC3339 timestamp")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var at time.Time
	if strings.TrimSpace(*atStr) != "" {
		parsed, err := contract.ParseUTC(strings.TrimSpace(*atStr))
		if err != nil {
			return err
		}
		at = parsed
	}

	if strings.TrimSpace(*socketPath) != "" && strings.TrimSpace(*graphFile) == "" {
		if strings.TrimSpace(*graphID) == "" {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--graph is required when querying live daemon")
		}
		cli, err := engine.NewClient(*socketPath)
		if err != nil {
			return err
		}
		rep, err := cli.Plan(ctx, strings.TrimSpace(*graphID), at)
		if err != nil {
			return err
		}
		return writeJSONLine(stdout, rep)
	}

	rawReg, err := readBoundedNonSymlinkFile(*regPath, 1<<20)
	if err != nil {
		return err
	}
	var bindings *registry.HostBindings
	if strings.TrimSpace(*bindingsPath) != "" {
		rawB, berr := readBoundedNonSymlinkFile(*bindingsPath, 1<<20)
		if berr != nil {
			return berr
		}
		var b registry.HostBindings
		if uerr := json.Unmarshal(rawB, &b); uerr != nil {
			return uerr
		}
		bindings = &b
	}
	rep, err := engine.PlanOffline(ctx, engine.PlanOptions{
		RawRegistry: rawReg,
		Bindings:    bindings,
		GraphID:     strings.TrimSpace(*graphID),
		GraphPath:   strings.TrimSpace(*graphFile),
		At:          at,
	})
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, rep)
}

func cmdServe(ctx context.Context, args []string, stdout io.Writer, hooks *serveHooks) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dbPath := fs.String("db", "eventum.db", "SQLite database path")
	socketPath := fs.String("socket", "eventum.sock", "owner-only Unix domain socket path")
	regPath := fs.String("registry", "", "optional registry JSON file to activate")
	bindingsPath := fs.String("bindings", "", "optional host bindings JSON file")
	policyPath := fs.String("policy", "", "optional authz policy JSON file")
	principal := fs.String("principal", "eventum.local", "local operator principal")
	offline := fs.Bool("offline", false, "allow offline registry compilation without host bindings")
	minDiskFree := fs.Uint64("min-disk-free", 0, "minimum disk free headroom bytes required for new ingress/starts")
	maxJournalBytes := fs.Int64("max-journal-bytes", 0, "maximum journal envelope bytes before rejecting new external ingress")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var rawReg []byte
	var err error
	if *regPath != "" {
		rawReg, err = readBoundedNonSymlinkFile(*regPath, 1<<20)
		if err != nil {
			return err
		}
	}
	var bindings *registry.HostBindings
	if *bindingsPath != "" {
		rawB, berr := readBoundedNonSymlinkFile(*bindingsPath, 1<<20)
		if berr != nil {
			return berr
		}
		var b registry.HostBindings
		if uerr := json.Unmarshal(rawB, &b); uerr != nil {
			return uerr
		}
		bindings = &b
	}

	var pol *authz.Policy
	if *policyPath != "" {
		rawP, perr := readBoundedNonSymlinkFile(*policyPath, 1<<20)
		if perr != nil {
			return perr
		}
		var p authz.Policy
		if uerr := json.Unmarshal(rawP, &p); uerr != nil {
			return uerr
		}
		pol = &p
	} else if len(rawReg) > 0 {
		dec, derr := contract.DecodeRegistry(rawReg)
		if derr == nil {
			p := engine.LocalOperatorPolicyForRegistry(dec, *principal, dec.Namespace)
			pol = &p
		}
	}

	cfg := engine.Config{
		DBPath:               *dbPath,
		RawRegistry:          rawReg,
		Bindings:             bindings,
		AllowOfflineRegistry: *offline,
		Policy:               pol,
		Principal:            *principal,
		MinDiskFreeBytes:     *minDiskFree,
		MaxJournalBytes:      *maxJournalBytes,
	}
	if hooks != nil {
		cfg.Executors = hooks.executors
		cfg.Guard = hooks.guard
		cfg.Claims = hooks.claims
		cfg.Graphs = hooks.graphs
		cfg.Clock = hooks.clock
		cfg.DiskFreeFn = hooks.diskFreeFn
		if hooks.minDiskFreeBytes > 0 && cfg.MinDiskFreeBytes == 0 {
			cfg.MinDiskFreeBytes = hooks.minDiskFreeBytes
		}
		if hooks.maxJournalBytes > 0 && cfg.MaxJournalBytes == 0 {
			cfg.MaxJournalBytes = hooks.maxJournalBytes
		}
	}

	eng, err := engine.Open(ctx, cfg)
	if err != nil {
		return err
	}
	recSum, err := eng.RecoverOnStartup(ctx)
	if err != nil {
		_ = eng.Close()
		return err
	}
	srv, err := engine.ListenUnix(eng, *socketPath)
	if err != nil {
		_ = eng.Close()
		return err
	}
	_ = writeJSONLine(stdout, map[string]any{
		"status":   "serving",
		"socket":   srv.Addr(),
		"recovery": recSum,
	})
	if hooks != nil && hooks.readyCh != nil {
		hooks.readyCh <- srv.Addr()
	}
	return srv.Serve(ctx)
}

func cmdPublish(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("publish", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", "eventum.sock", "daemon Unix socket path")
	principal := fs.String("principal", "eventum.local", "publisher principal")
	filePath := fs.String("file", "", "event JSON file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *filePath == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--file is required")
	}
	raw, err := readBoundedNonSymlinkFile(*filePath, 1<<20)
	if err != nil {
		return err
	}
	cli, err := engine.NewClient(*socketPath)
	if err != nil {
		return err
	}
	res, err := cli.Publish(ctx, *principal, raw)
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, res)
}

func cmdAdminToggle(ctx context.Context, args []string, pause bool, stdout io.Writer) error {
	name := "resume"
	if pause {
		name = "pause"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", "eventum.sock", "daemon Unix socket path")
	operator := fs.String("operator", "eventum.local", "operator principal")
	just := fs.String("justification", "operator action", "audit justification")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cli, err := engine.NewClient(*socketPath)
	if err != nil {
		return err
	}
	if pause {
		if err := cli.Pause(ctx, *operator, *just); err != nil {
			return err
		}
		return writeJSONLine(stdout, map[string]bool{"paused": true})
	}
	dr, err := cli.Resume(ctx, *operator, *just)
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, dr)
}

func cmdStatus(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", "eventum.sock", "daemon Unix socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cli, err := engine.NewClient(*socketPath)
	if err != nil {
		return err
	}
	st, err := cli.Status(ctx)
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, st)
}

func cmdExplain(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", "eventum.sock", "daemon Unix socket path")
	runKey := fs.String("run", "", "workflow run key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *runKey == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--run is required")
	}
	cli, err := engine.NewClient(*socketPath)
	if err != nil {
		return err
	}
	rep, err := cli.Explain(ctx, contract.Key(*runKey))
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, rep)
}

func cmdCancel(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("cancel", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", "eventum.sock", "daemon Unix socket path")
	runKey := fs.String("run", "", "workflow run key")
	operator := fs.String("operator", "eventum.local", "operator principal")
	just := fs.String("justification", "operator cancel", "audit justification")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *runKey == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--run is required")
	}
	cli, err := engine.NewClient(*socketPath)
	if err != nil {
		return err
	}
	if err := cli.Cancel(ctx, contract.Key(*runKey), *operator, *just); err != nil {
		return err
	}
	return writeJSONLine(stdout, map[string]any{"cancelled": true, "run_key": *runKey})
}

func cmdDead(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 || args[0] != "list" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "usage: eventum dead list [flags]")
	}
	fs := flag.NewFlagSet("dead list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", "eventum.sock", "daemon Unix socket path")
	ns := fs.String("namespace", "", "namespace filter")
	limit := fs.Int("limit", 100, "max dead letters")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	cli, err := engine.NewClient(*socketPath)
	if err != nil {
		return err
	}
	dls, err := cli.DeadList(ctx, *ns, *limit)
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, dls)
}

func cmdRedrive(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("redrive", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", "eventum.sock", "daemon Unix socket path")
	key := fs.String("key", "", "dead-letter key")
	dryRun := fs.Bool("dry-run", true, "dry run without mutation")
	confirm := fs.Bool("confirm", false, "explicit confirmation required when --dry-run=false")
	operator := fs.String("operator", "eventum.local", "operator principal")
	just := fs.String("justification", "", "explicit audit justification (required when --dry-run=false)")
	maxCount := fs.Int("max", 100, "max items")
	if err := fs.Parse(args); err != nil {
		return err
	}
	justification := strings.TrimSpace(*just)
	if !*dryRun {
		if !*confirm {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonPreconditionRequired,
				"mutating redrive requires explicit --confirm flag alongside --dry-run=false")
		}
		if justification == "" {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
				"mutating redrive requires non-empty --justification")
		}
	} else if justification == "" {
		justification = "dry-run inspection"
	}
	cli, err := engine.NewClient(*socketPath)
	if err != nil {
		return err
	}
	res, err := cli.Redrive(ctx, contract.RedriveRequest{
		Operator:      strings.TrimSpace(*operator),
		Justification: justification,
		Key:           contract.Key(strings.TrimSpace(*key)),
		DryRun:        *dryRun,
		MaxCount:      *maxCount,
	})
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, res)
}

func cmdResolve(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("resolve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", "eventum.sock", "daemon Unix socket path")
	effKey := fs.String("effect", "", "unknown effect key")
	applyKey := fs.String("apply", "", "unknown or quarantined apply intent key")
	receipt := fs.String("receipt", "", "receipt reference to verify against trusted executor/evidence")
	status := fs.String("status", "", "target status (effect: accepted|failed|cancelled|rejected; apply: obsolete|postimage_observed)")
	operator := fs.String("operator", "eventum.local", "operator principal")
	just := fs.String("justification", "", "audit justification")
	evidencePath := fs.String("evidence", "", "optional verified Evidence JSON file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ek := strings.TrimSpace(*effKey)
	ak := strings.TrimSpace(*applyKey)
	rcpt := strings.TrimSpace(*receipt)
	st := strings.TrimSpace(*status)
	justification := strings.TrimSpace(*just)

	if ek == "" && ak == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "either --effect or --apply is required")
	}
	if ek != "" && ak != "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--effect and --apply are mutually exclusive")
	}
	if st == "" && ek != "" && rcpt != "" {
		st = string(contract.EffectAccepted)
	}
	if st == "" || justification == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--status and --justification are required")
	}
	var ev *contract.Evidence
	if strings.TrimSpace(*evidencePath) != "" {
		rawEv, eerr := readBoundedNonSymlinkFile(strings.TrimSpace(*evidencePath), 1<<20)
		if eerr != nil {
			return eerr
		}
		var parsed contract.Evidence
		if uerr := json.Unmarshal(rawEv, &parsed); uerr != nil {
			return uerr
		}
		if rcpt != "" && parsed.ReceiptRef != "" && parsed.ReceiptRef != rcpt {
			return contract.NewError(contract.ErrKindDenied, contract.ReasonReceiptMismatch,
				fmt.Sprintf("--receipt %q mismatches evidence file receipt_ref %q", rcpt, parsed.ReceiptRef))
		}
		if rcpt != "" && parsed.ReceiptRef == "" {
			parsed.ReceiptRef = rcpt
		}
		ev = &parsed
	} else if rcpt != "" {
		// NEVER assert Verified=true on a raw CLI --receipt flag; Engine must
		// independently verify receipt against the registered trusted executor.
		ev = &contract.Evidence{
			ReceiptRef: rcpt,
			Verified:   false,
		}
	}
	cli, err := engine.NewClient(*socketPath)
	if err != nil {
		return err
	}
	if err := cli.Resolve(ctx, contract.OperatorResolution{
		EffectKey:     contract.Key(ek),
		ApplyKey:      contract.Key(ak),
		TargetStatus:  st,
		Operator:      strings.TrimSpace(*operator),
		Justification: justification,
		Evidence:      ev,
	}); err != nil {
		return err
	}
	resp := map[string]any{"resolved": true, "status": st}
	if ek != "" {
		resp["effect_key"] = ek
	}
	if ak != "" {
		resp["apply_key"] = ak
	}
	return writeJSONLine(stdout, resp)
}

func cmdBackfill(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("backfill", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", "eventum.sock", "daemon Unix socket path")
	ns := fs.String("ns", "", "namespace")
	sub := fs.String("sub", "", "subscription ID")
	ver := fs.Uint64("ver", 1, "subscription version")
	fromSeq := fs.Uint64("from-seq", 1, "start sequence (inclusive)")
	toSeq := fs.Uint64("to-seq", 0, "end sequence (inclusive)")
	dryRun := fs.Bool("dry-run", true, "dry run")
	operator := fs.String("operator", "eventum.local", "operator principal")
	just := fs.String("justification", "operator backfill", "audit justification")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cli, err := engine.NewClient(*socketPath)
	if err != nil {
		return err
	}
	_ = *just
	res, err := cli.Backfill(ctx, router.BackfillRequest{
		Principal:      *operator,
		Namespace:      *ns,
		SubscriptionID: *sub,
		Version:        *ver,
		FromSeq:        *fromSeq,
		ToSeq:          *toSeq,
		DryRun:         *dryRun,
	})
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, res)
}

func cmdReplay(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dbPath := fs.String("db", "eventum.db", "source SQLite database path")
	throughSeq := fs.Uint64("through", 0, "replay journal through sequence (0 = full)")
	caseID := fs.String("case", "", "optional trace case identifier")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tr, err := engine.Replay(ctx, engine.ReplayOptions{
		SourceDBPath: *dbPath,
		ThroughSeq:   *throughSeq,
		CaseID:       *caseID,
	})
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, tr)
}

func readBoundedNonSymlinkFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonNotFound, fmt.Sprintf("file %q not found", path))
		}
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, contract.NewError(contract.ErrKindDenied, contract.ReasonInvalidID, fmt.Sprintf("refusing symlink file %q", path))
	}
	if info.Size() > maxBytes {
		return nil, contract.NewError(contract.ErrKindInvalid, contract.ReasonEnvelopeTooLarge, fmt.Sprintf("file %q exceeds %d bytes", path, maxBytes))
	}
	return os.ReadFile(path)
}

func writeJSONLine(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}
