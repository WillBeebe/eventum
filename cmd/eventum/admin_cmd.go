package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/admin"
	"github.com/WillBeebe/eventum/internal/engine"
	"github.com/WillBeebe/eventum/internal/store"
)

type keyValueFlag map[string]string

func (m *keyValueFlag) String() string {
	return ""
}

func (m *keyValueFlag) Set(val string) error {
	k, v, ok := strings.Cut(val, "=")
	k = strings.TrimSpace(k)
	v = strings.TrimSpace(v)
	if !ok || k == "" || v == "" {
		return fmt.Errorf("expected key=value pair, got %q", val)
	}
	if *m == nil {
		*m = make(map[string]string)
	}
	(*m)[k] = v
	return nil
}

func cmdBackup(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", "", "optional live daemon Unix socket path (SQLite backup only)")
	dbPath := fs.String("db", "", "offline SQLite database path")
	dest := fs.String("dest", "", "backup destination directory (offline bundle) or DB file (socket mode)")
	ns := fs.String("namespace", "", "optional namespace")
	operator := fs.String("operator", "eventum.local", "operator principal")
	just := fs.String("justification", "operator backup", "audit justification")
	pauseBefore := fs.Bool("pause", false, "pause runtime before snapshotting (offline mode)")
	var graphFlags keyValueFlag
	fs.Var(&graphFlags, "graph", "repeatable graphID=/abs/path/to/graph.json to snapshot alongside DB")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*dest) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--dest is required")
	}

	if strings.TrimSpace(*socketPath) != "" && strings.TrimSpace(*dbPath) == "" {
		cli, err := engine.NewClient(*socketPath)
		if err != nil {
			return err
		}
		man, err := cli.Backup(ctx, strings.TrimSpace(*dest), strings.TrimSpace(*operator), strings.TrimSpace(*just))
		if err != nil {
			return err
		}
		return writeJSONLine(stdout, man)
	}

	if strings.TrimSpace(*dbPath) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "either --db (offline bundle) or --socket (live backup) is required")
	}
	graphs := make(map[string]contract.GraphRef, len(graphFlags))
	for gid, gp := range graphFlags {
		graphs[gid] = contract.GraphRef{
			Namespace:    strings.TrimSpace(*ns),
			GraphID:      gid,
			Epoch:        1,
			ResolvedPath: gp,
		}
	}
	bundle, err := admin.Backup(ctx, admin.BackupOptions{
		DBPath:            strings.TrimSpace(*dbPath),
		DestDir:           strings.TrimSpace(*dest),
		Graphs:            graphs,
		Namespace:         strings.TrimSpace(*ns),
		Operator:          strings.TrimSpace(*operator),
		Justification:     strings.TrimSpace(*just),
		PauseBeforeBackup: *pauseBefore,
	})
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, bundle)
}

func cmdRestore(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fromDir := fs.String("from", "", "source backup bundle directory")
	destDB := fs.String("db", "", "new isolated destination SQLite database path (must not exist)")
	ns := fs.String("namespace", "", "optional namespace")
	operator := fs.String("operator", "eventum.local", "operator principal")
	just := fs.String("justification", "operator isolated restore", "audit justification")
	var restoreGraphs keyValueFlag
	fs.Var(&restoreGraphs, "restore-graph", "repeatable graphID=/new/path/to/graph.json destination")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*fromDir) == "" || strings.TrimSpace(*destDB) == "" {
		return contract.NewError(contract.ErrKindInvalid, contract.ReasonInvalidID, "--from and --db are required")
	}
	st, rep, err := admin.Restore(ctx, admin.RestoreOptions{
		BackupDir:     strings.TrimSpace(*fromDir),
		DestDBPath:    strings.TrimSpace(*destDB),
		RestoreGraphs: map[string]string(restoreGraphs),
		Namespace:     strings.TrimSpace(*ns),
		Operator:      strings.TrimSpace(*operator),
		Justification: strings.TrimSpace(*just),
	})
	if err != nil {
		return err
	}
	if cerr := st.Close(); cerr != nil {
		return cerr
	}
	return writeJSONLine(stdout, rep)
}

func cmdExportHandles(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("export-handles", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dbPath := fs.String("db", "eventum.db", "SQLite database path (opened read-only)")
	ns := fs.String("namespace", "", "optional namespace filter")
	atStr := fs.String("at", "", "optional explicit UTC RFC3339 timestamp")
	outPath := fs.String("out", "", "optional private 0600 output JSON file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	at := time.Now().UTC()
	if strings.TrimSpace(*atStr) != "" {
		parsed, err := contract.ParseUTC(strings.TrimSpace(*atStr))
		if err != nil {
			return err
		}
		at = parsed
	}
	st, err := store.Open(ctx, strings.TrimSpace(*dbPath), store.Options{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	inv, err := admin.ExportUnresolvedHandles(ctx, st, strings.TrimSpace(*ns), nil, at)
	if err != nil {
		return err
	}
	if strings.TrimSpace(*outPath) != "" {
		p := strings.TrimSpace(*outPath)
		if info, lerr := os.Lstat(p); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return contract.NewError(contract.ErrKindInvalid, contract.ReasonGraphSymlink, fmt.Sprintf("refusing symlink output path %q", p))
		}
		dir := filepath.Dir(p)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		b, err := json.MarshalIndent(inv, "", "  ")
		if err != nil {
			return err
		}
		tmp, err := os.CreateTemp(dir, ".eventum-handles-*.tmp")
		if err != nil {
			return err
		}
		tmpPath := tmp.Name()
		cleanup := true
		defer func() {
			if cleanup {
				_ = os.Remove(tmpPath)
			}
		}()
		if _, err := tmp.Write(append(b, '\n')); err != nil {
			_ = tmp.Close()
			return err
		}
		if err := tmp.Sync(); err != nil {
			_ = tmp.Close()
			return err
		}
		if err := tmp.Close(); err != nil {
			return err
		}
		if err := os.Chmod(tmpPath, 0o600); err != nil {
			return err
		}
		if err := os.Rename(tmpPath, p); err != nil {
			return err
		}
		cleanup = false
	}
	return writeJSONLine(stdout, inv)
}

func cmdMetrics(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("metrics", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	socketPath := fs.String("socket", "eventum.sock", "daemon Unix socket path")
	minDisk := fs.Uint64("min-disk-free", 0, "disk free alert threshold bytes")
	maxJournal := fs.Int64("max-journal-bytes", 0, "journal bytes alert threshold")
	staleWarn := fs.Int64("stale-warn-s", 0, "max stale age warning threshold seconds")
	timerWarn := fs.Int64("timer-lag-warn-s", 0, "timer lag warning threshold seconds")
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
	journalBytes, err := cli.JournalBytes(ctx)
	if err != nil {
		return err
	}
	snap, err := admin.CollectMetrics(ctx, st, journalBytes, admin.MetricsOptions{
		MinDiskFreeBytes:  *minDisk,
		MaxJournalBytes:   *maxJournal,
		MaxStaleAgeWarnS:  *staleWarn,
		MaxTimerLagWarnS:  *timerWarn,
		DiskFreeThreshold: *minDisk > 0,
	})
	if err != nil {
		return err
	}
	return writeJSONLine(stdout, snap)
}
