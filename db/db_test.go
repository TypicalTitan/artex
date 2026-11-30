package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

type schemaExecFunc func(context.Context, string, ...any) (sql.Result, error)

func (f schemaExecFunc) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return f(ctx, query, args...)
}

func TestApplySchemaRetriesOnlyDeadlocks(t *testing.T) {
	deadlockAttempts := 0
	delays := []time.Duration{}
	err := applySchemaWithRetry(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		deadlockAttempts++
		if deadlockAttempts < 3 {
			return nil, &pgconn.PgError{Code: "40P01", Message: "deadlock detected"}
		}
		return nil, nil
	}), func(delay time.Duration) {
		delays = append(delays, delay)
	})
	if err != nil {
		t.Fatal(err)
	}
	if deadlockAttempts != 3 {
		t.Fatalf("schema attempts=%d, want 3", deadlockAttempts)
	}
	if len(delays) != 2 || delays[0] != schemaDeadlockRetryDelays[0] || delays[1] != schemaDeadlockRetryDelays[1] {
		t.Fatalf("schema retry delays=%v", delays)
	}

	nonRetryable := errors.New("permission denied")
	nonRetryableAttempts := 0
	err = applySchemaWithRetry(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		nonRetryableAttempts++
		return nil, nonRetryable
	}), func(time.Duration) {
		t.Fatal("non-deadlock error must not be retried")
	})
	if !errors.Is(err, nonRetryable) || nonRetryableAttempts != 1 {
		t.Fatalf("non-retryable result: attempts=%d err=%v", nonRetryableAttempts, err)
	}
}

// testDSN returns the configured DSN, skipping the test when neither the env var
// nor a config file supplies one (DSN no longer has a built-in default).
func testDSN(t *testing.T) string {
	t.Helper()
	dsn, _, err := DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	return dsn
}

// TestOpenSeed opens the live dev PG, applies schema, seeds, and verifies the
// builtin agents + their variable catalog exist. Skips if PG is unreachable.
func TestOpenSeed(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	wantAgents := len(builtinAgents)
	var agents int
	if err := d.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("want %d builtin agents, got %d", wantAgents, agents)
	}

	// planner should have at least its seeded catalog vars
	wantPlannerVars := 0
	for _, a := range builtinAgents {
		if a.key == "planner" {
			wantPlannerVars = len(a.vars)
			break
		}
	}
	var plannerVars int
	if err := d.QueryRow(`
SELECT count(*) FROM agent_prompt_vars v
JOIN agents a ON a.id = v.agent_id
WHERE a.key = 'planner'`).Scan(&plannerVars); err != nil {
		t.Fatal(err)
	}
	if plannerVars < wantPlannerVars {
		t.Fatalf("want at least %d planner vars, got %d", wantPlannerVars, plannerVars)
	}

	// re-open must be idempotent (no duplicate agents)
	d2, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d2.Close()
	if err := d2.QueryRow(`SELECT count(*) FROM agents WHERE builtin`).Scan(&agents); err != nil {
		t.Fatal(err)
	}
	if agents != wantAgents {
		t.Fatalf("after re-open want %d agents, got %d", wantAgents, agents)
	}
}

// TestSeedReaMcpServer verifies the built-in REA (reverse-engineering) stdio MCP
// server row is seeded with the fixed command/args/env, including the mandatory
// "session" triage tool family.
func TestSeedReaMcpServer(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	var (
		transport, command string
		argsRaw, envRaw    []byte
		enabled            bool
	)
	if err := d.QueryRow(`SELECT transport, command, args, env, enabled FROM mcp_servers WHERE name='rea'`).
		Scan(&transport, &command, &argsRaw, &envRaw, &enabled); err != nil {
		t.Fatalf("rea mcp row: %v", err)
	}
	if transport != "stdio" {
		t.Fatalf("transport=%q, want stdio", transport)
	}
	if command != "/usr/local/bin/rea" {
		t.Fatalf("command=%q, want /usr/local/bin/rea", command)
	}
	if !enabled {
		t.Fatal("rea mcp should be enabled")
	}
	var args []string
	if err := json.Unmarshal(argsRaw, &args); err != nil {
		t.Fatal(err)
	}
	if len(args) != 1 || args[0] != "mcp" {
		t.Fatalf("args=%v, want [mcp]", args)
	}
	var env map[string]string
	if err := json.Unmarshal(envRaw, &env); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"REA_ANALYSIS_PROVIDER", "REA_MCP_TOOL_FAMILIES", "REA_GHIDRA_PROJECT_PATH", "REA_GHIDRA_STARTUP_TIMEOUT_MS"} {
		if env[k] == "" {
			t.Fatalf("env missing %s: %v", k, env)
		}
	}
	if env["REA_ANALYSIS_PROVIDER"] != "ghidra" {
		t.Fatalf("REA_ANALYSIS_PROVIDER=%q, want ghidra", env["REA_ANALYSIS_PROVIDER"])
	}
	if !strings.Contains(","+env["REA_MCP_TOOL_FAMILIES"]+",", ",session,") {
		t.Fatalf("REA_MCP_TOOL_FAMILIES=%q must include the session triage floor", env["REA_MCP_TOOL_FAMILIES"])
	}
}

// TestSeedBinaryRePentestSkillVisibility verifies the binary-re-pentest skill is
// made visible to the engine worker by default (keyed by skill directory name).
func TestSeedBinaryRePentestSkillVisibility(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	var enabled bool
	if err := d.QueryRow(`SELECT v.enabled FROM agent_skill_visibility v JOIN agents a ON a.id=v.agent_id WHERE a.key='worker' AND v.skill_name='binary-re-pentest'`).
		Scan(&enabled); err != nil {
		t.Fatalf("worker/binary-re-pentest visibility row: %v", err)
	}
	if !enabled {
		t.Fatal("binary-re-pentest should be enabled for worker")
	}
}
