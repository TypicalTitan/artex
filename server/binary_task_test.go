package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestCreateBinaryRETask drives the binary-RE task-create path: it must
// register the handed-over artifact as an `app` asset, create a task anchored
// to that asset, and seed the task's FIRST intent with the RE-first directive
// that names the binary-re-pentest skill (R6: both seed_first_intent AND
// first_intent_text must be honored together, or the directive is a no-op).
func TestCreateBinaryRETask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)

	artifactPath := "/data/rea/artifacts/sample.bin"
	body, _ := json.Marshal(map[string]string{"path": artifactPath})
	req := httptest.NewRequest("POST", "/api/tasks/binary", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.createBinaryRETask(w, req)

	if w.Code != 201 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var resp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v, body=%s", err, w.Body.String())
	}
	if resp.ID == "" {
		t.Fatal("response missing task id")
	}

	task, ok := m.Task(resp.ID)
	if !ok {
		t.Fatalf("task %s not found", resp.ID)
	}

	// (a) an `app` asset exists for the artifact path.
	taskID, _ := strconv.ParseInt(resp.ID, 10, 64)
	assets, err := m.Assets().QueryByTask(taskID, "app", 10, 0)
	if err != nil {
		t.Fatalf("QueryByTask: %v", err)
	}
	var found *db.Asset
	for _, a := range assets {
		if a.AppDescription == artifactPath {
			found = a
			break
		}
	}
	if found == nil {
		t.Fatalf("no app asset for path %q among %d assets anchored to task", artifactPath, len(assets))
	}

	// (b) task exists (already confirmed by m.Task above).

	// (c) the newest seeded intent summary is the RE directive and names the skill.
	nodes, _, err := task.Store.NodesPage(db.NodeFilter{Kinds: []string{db.KindIntent}}, 1, 1)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("newest intent: nodes=%d err=%v", len(nodes), err)
	}
	var p struct {
		Summary string `json:"summary"`
	}
	if err := json.Unmarshal(nodes[0].Payload, &p); err != nil {
		t.Fatal(err)
	}
	wantDirective := binaryREDirective(artifactPath)
	if p.Summary != wantDirective {
		t.Fatalf("seeded intent summary = %q, want %q", p.Summary, wantDirective)
	}
	if !strings.Contains(p.Summary, "binary-re-pentest") {
		t.Fatalf("seeded intent summary %q does not name binary-re-pentest", p.Summary)
	}
}

// TestCreateBinaryRETaskRejectsPathOutsideArtifactsDir ensures a path outside
// /data/rea/artifacts (including traversal attempts) is rejected.
func TestCreateBinaryRETaskRejectsPathOutsideArtifactsDir(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)

	bad := []string{
		"/etc/passwd",
		"/data/rea/artifacts/../../etc/passwd",
		"/data/rea/artifacts-evil/x.bin",
		"relative/path.bin",
		"",
	}
	for _, p := range bad {
		body, _ := json.Marshal(map[string]string{"path": p})
		req := httptest.NewRequest("POST", "/api/tasks/binary", bytes.NewReader(body))
		w := httptest.NewRecorder()
		s.createBinaryRETask(w, req)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("path %q: status = %d, want 400; body=%s", p, w.Code, w.Body.String())
		}
	}
}

// TestCreateBinaryRETaskDomainLikeFilenameSeedsNoTarget guards against a
// domain-like artifact filename being parsed by seed() into a real network
// target asset, while the app asset, its task anchor and the RE directive
// remain intact.
func TestCreateBinaryRETaskDomainLikeFilenameSeedsNoTarget(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)

	artifactPath := "/data/rea/artifacts/app.example.com.apk"
	body, _ := json.Marshal(map[string]string{"path": artifactPath})
	w := httptest.NewRecorder()
	s.createBinaryRETask(w, httptest.NewRequest("POST", "/api/tasks/binary", bytes.NewReader(body)))
	if w.Code != 201 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var resp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	task, _ := m.Task(resp.ID)
	taskID, _ := strconv.ParseInt(resp.ID, 10, 64)

	// Every asset linked to the task: only the artifact app asset may exist.
	for _, typ := range []string{"root_domain", "http_service", "subdomain", "ip", "service"} {
		got, err := m.Assets().QueryByTask(taskID, typ, 10, 0)
		if err != nil {
			t.Fatalf("QueryByTask(%s): %v", typ, err)
		}
		if len(got) != 0 {
			t.Fatalf("filename-derived %s asset created: %+v", typ, got[0])
		}
	}
	apps, err := m.Assets().QueryByTask(taskID, "app", 10, 0)
	if err != nil || len(apps) != 1 || apps[0].AppDescription != artifactPath {
		t.Fatalf("app assets = %v err=%v, want exactly the artifact", apps, err)
	}

	// Anchor from the origin fact to the app asset still exists.
	origin, err := task.Store.OriginFactID()
	if err != nil || origin <= 0 {
		t.Fatalf("origin fact: %d %v", origin, err)
	}
	var n int
	if err := m.PG().QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, origin, apps[0].ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("anchor count = %d err=%v", n, err)
	}

	// RE directive still seeded.
	nodes, _, err := task.Store.NodesPage(db.NodeFilter{Kinds: []string{db.KindIntent}}, 1, 1)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("newest intent: nodes=%d err=%v", len(nodes), err)
	}
	var p struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(nodes[0].Payload, &p)
	if p.Summary != binaryREDirective(artifactPath) {
		t.Fatalf("summary = %q", p.Summary)
	}
}

func TestValidateArtifactPathSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.bin")
	if err := os.WriteFile(secret, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "evil.bin")
	if err := os.Symlink(secret, link); err != nil {
		t.Skip("symlink unsupported: ", err)
	}
	if _, err := validateArtifactPathIn(link, root); err == nil {
		t.Fatalf("symlink escaping root must be rejected")
	}
	regular := filepath.Join(root, "ok.bin")
	if err := os.WriteFile(regular, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := validateArtifactPathIn(regular, root); err != nil {
		t.Fatalf("regular path rejected: %v", err)
	}
	if _, err := validateArtifactPathIn(filepath.Join(root, "missing.bin"), root); err != nil {
		t.Fatalf("non-existent path must pass string validation: %v", err)
	}
}
