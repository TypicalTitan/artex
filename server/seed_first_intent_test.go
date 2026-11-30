package server

import (
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestSeedFirstIntentCustomText(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)

	cases := []struct {
		name   string
		custom string
		want   func(*Task) string
	}{
		{"custom", "先逆向目标制品，再分析漏洞", func(*Task) string { return "先逆向目标制品，再分析漏洞" }},
		{"default", "", func(task *Task) string {
			return "完成任务目标：" + task.Goal + "（任务：" + task.Description + "）"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			task, err := m.CreateTaskWithOptions("seed intent "+tc.name, "seed goal "+tc.name, db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			s.launchTask(task, task.Description+" "+task.Goal, true, tc.custom)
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
			if want := tc.want(task); p.Summary != want {
				t.Fatalf("summary = %q, want %q", p.Summary, want)
			}
		})
	}
}
