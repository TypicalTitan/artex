package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// reaArtifactsDir is the local directory REA-Artex-Mesh hands binary artifacts
// into (Task 1). Only paths rooted here may be registered as a binary-RE
// task's app asset.
const reaArtifactsDir = "/data/rea/artifacts"

// binaryTaskReq is the body for POST /api/tasks/binary.
type binaryTaskReq struct {
	Path        string `json:"path"`
	Description string `json:"description,omitempty"`
	Goal        string `json:"goal,omitempty"`
}

// validateArtifactPath cleans path and verifies it is rooted under
// reaArtifactsDir, rejecting traversal/escape (e.g. "..", or a sibling
// directory that merely shares the prefix like "/data/rea/artifacts-evil").
// It validates the path string only — the file need not exist.
func validateArtifactPath(path string) (string, error) {
	return validateArtifactPathIn(path, reaArtifactsDir)
}

// validateArtifactPathIn is validateArtifactPath against an explicit root.
// If the path exists, symlinks are resolved and the resolved path must still
// be under the (resolved) root; non-existent paths keep string-only checks.
func validateArtifactPathIn(path, root string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", fmt.Errorf("path is required")
	}
	clean := filepath.Clean(path)
	if !filepath.IsAbs(clean) {
		return "", fmt.Errorf("path must be absolute")
	}
	under := func(p, r string) bool {
		return p == r || strings.HasPrefix(p, r+string(filepath.Separator))
	}
	if !under(clean, root) {
		return "", fmt.Errorf("path must be under %s", root)
	}
	if resolved, err := filepath.EvalSymlinks(clean); err == nil {
		resolvedRoot := root
		if rr, rerr := filepath.EvalSymlinks(root); rerr == nil {
			resolvedRoot = rr
		}
		if !under(resolved, resolvedRoot) {
			return "", fmt.Errorf("path must be under %s (symlink escapes root)", root)
		}
	}
	return clean, nil
}

// binaryREDirective builds the RE-first seed-intent text for a binary
// artifact. It must name the binary-re-pentest skill verbatim so the worker's
// Skill-tool listing cues the load (spec §6.2).
func binaryREDirective(path string) string {
	return fmt.Sprintf("逆向交付的二进制产物（路径：%s）：加载 binary-re-pentest 技能，先用 REA 完整逆向并按技能清单记录事实，再基于逆向结论做静态漏洞分析。", path)
}

// createBinaryRETask registers a handed-over local artifact as an ARTEX `app`
// asset, creates a task anchored to that asset, and launches it so the FIRST
// seeded intent is the RE-first directive naming binary-re-pentest. Reuses
// the existing task-create (CreateTaskWithOptions) + launchTask flow rather
// than duplicating task-create machinery.
func (s *Server) createBinaryRETask(w http.ResponseWriter, r *http.Request) {
	var req binaryTaskReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	cleanPath, err := validateArtifactPath(req.Path)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	description := strings.TrimSpace(req.Description)
	if description == "" {
		description = "二进制逆向+渗透：" + filepath.Base(cleanPath)
	}
	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		goal = "完整逆向交付的二进制产物并做静态漏洞分析"
	}

	t, err := s.m.CreateTaskWithOptions(description, goal, db.TaskCreateOptions{})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	if as := s.m.Assets(); as != nil {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		assetID, err := as.UpsertApp(db.UpsertAppReq{
			Name:        filepath.Base(cleanPath),
			Description: cleanPath, // UpsertAppReq has no dedicated path field; the artifact's local path is its identifying metadata.
			Category:    "binary-artifact",
			TaskID:      taskID,
		})
		if err != nil {
			log.Printf("[binary-task] task %s: UpsertApp 失败: %v", t.ID, err)
			writeErr(w, 500, "failed to register artifact asset: "+err.Error())
			return
		} else if assetID > 0 {
			// Anchor the asset to the task via ARTEX's established mechanism
			// (mirrors seed()'s root-asset anchoring in server.go): record task
			// provenance, then link the asset from the task's origin fact.
			if err := as.SetTaskAssetSource(taskID, assetID, "task", "二进制交付物逆向任务初始化", nil); err != nil {
				log.Printf("[binary-task] task %s: SetTaskAssetSource 失败: %v", t.ID, err)
				writeErr(w, 500, "failed to anchor artifact asset: "+err.Error())
				return
			}
			if begin, _ := t.Store.OriginFactID(); begin > 0 {
				_ = t.Store.Anchor(begin, assetID)
			}
		}
	}

	log.Printf("[binary-task] 新建二进制逆向任务 #%s 制品: %s", t.ID, cleanPath)
	// R6: seed_first_intent=true AND first_intent_text=<RE directive> must both
	// be set — first_intent_text is ignored unless seed_first_intent is true.
	// seedText is a fixed string with no domain/IP/URL token: seed() would otherwise
	// parse a domain-like artifact filename (e.g. app.example.com.apk) into a real
	// network target asset. The origin fact anchored above is created at task
	// creation, independent of seed(), so anchoring is unaffected.
	s.launchTask(t, "二进制逆向任务", true, binaryREDirective(cleanPath))
	writeJSON(w, 201, taskDTO(t, s.resolvedTaskStatus(t)))
}
