package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/supervisor"
)

func cmdSupervisor(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			"usage: eventum supervisor <status|pause|resume|shadow on|off|explain --swarm <id>|verify-log [--db <path>]> [flags]")
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "status":
		return cmdSupervisorStatus(ctx, rest, stdout)
	case "pause":
		return cmdSupervisorToggle(ctx, rest, true, stdout)
	case "resume":
		return cmdSupervisorToggle(ctx, rest, false, stdout)
	case "shadow":
		return cmdSupervisorShadow(ctx, rest, stdout)
	case "explain":
		return cmdSupervisorExplain(ctx, rest, stdout)
	case "verify-log":
		return cmdSupervisorVerifyLog(rest, stdout)
	default:
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("unknown supervisor subcommand %q", sub))
	}
}

func defaultSupervisorSocket() string {
	if s := strings.TrimSpace(os.Getenv("EVENTUMD_SOCKET")); s != "" {
		return s
	}
	return supervisor.DefaultSocketPath()
}

func defaultSupervisorDB() (string, error) {
	if d := strings.TrimSpace(os.Getenv("EVENTUMD_DB")); d != "" {
		return d, nil
	}
	return supervisor.DefaultDBPath()
}

func cmdSupervisorStatus(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("supervisor status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", defaultSupervisorSocket(), "eventumd Unix control socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cli, err := supervisor.NewClient(*socketPath)
	if err != nil {
		return err
	}
	rep, err := cli.Status(ctx)
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, rep)
}

func cmdSupervisorToggle(ctx context.Context, args []string, pause bool, stdout io.Writer) error {
	name := "supervisor resume"
	if pause {
		name = "supervisor pause"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", defaultSupervisorSocket(), "eventumd Unix control socket path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cli, err := supervisor.NewClient(*socketPath)
	if err != nil {
		return err
	}
	var st supervisor.ControlState
	if pause {
		st, err = cli.Pause(ctx)
	} else {
		st, err = cli.Resume(ctx)
	}
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, st)
}

func cmdSupervisorShadow(ctx context.Context, args []string, stdout io.Writer) error {
	// Support both `shadow on|off [--socket ...]` and `shadow [--socket ...] on|off`.
	var flagArgs []string
	var posArgs []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flagArgs = append(flagArgs, a)
			if !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flagArgs = append(flagArgs, args[i])
			}
			continue
		}
		posArgs = append(posArgs, a)
	}

	fs := flag.NewFlagSet("supervisor shadow", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", defaultSupervisorSocket(), "eventumd Unix control socket path")
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(posArgs) != 1 {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			"usage: eventum supervisor shadow <on|off> [--socket <path>]")
	}

	var shadow bool
	switch strings.ToLower(strings.TrimSpace(posArgs[0])) {
	case "on":
		shadow = true
	case "off":
		shadow = false
	default:
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID,
			fmt.Sprintf("invalid shadow mode %q: expected on or off", posArgs[0]))
	}

	cli, err := supervisor.NewClient(*socketPath)
	if err != nil {
		return err
	}
	st, err := cli.SetShadow(ctx, shadow)
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, st)
}

func cmdSupervisorExplain(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("supervisor explain", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", defaultSupervisorSocket(), "eventumd Unix control socket path")
	swarmID := fs.String("swarm", "", "swarm ID to inspect")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*swarmID) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--swarm is required")
	}
	cli, err := supervisor.NewClient(*socketPath)
	if err != nil {
		return err
	}
	rep, err := cli.Explain(ctx, strings.TrimSpace(*swarmID))
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, rep)
}

func cmdSupervisorVerifyLog(args []string, stdout io.Writer) error {
	defDB, defErr := defaultSupervisorDB()
	fs := flag.NewFlagSet("supervisor verify-log", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dbPath := fs.String("db", defDB, "supervisor SQLite database path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	p := strings.TrimSpace(*dbPath)
	if p == "" {
		if defErr != nil {
			return defErr
		}
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--db is required")
	}
	rep, verr := supervisor.VerifyLog(p)
	if jerr := writeJSONLine(stdout, rep); jerr != nil && verr == nil {
		return jerr
	}
	return verr
}
