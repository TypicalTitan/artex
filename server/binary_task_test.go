package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
