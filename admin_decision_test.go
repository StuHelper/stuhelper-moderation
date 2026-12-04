package moderation_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	m "github.com/StuHelper/stuhelper-moderation"
	"github.com/StuHelper/stuhelper-moderation/httpapi"
)

func TestAdminDecisionsNeedNoManualReason(t *testing.T) {
	s, _, now := fixture(t)
	h := httpapi.Handler{Service: s, Authenticate: func(r *http.Request) (m.Principal, error) {
		return m.Principal{Subject: r.Header.Get("X-Actor")}, nil
	}}.Routes()
	post := func(path, actor, key, body string, status int, output any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/moderation/tasks"+path, strings.NewReader(body))
		req.Header.Set("X-Actor", actor)
		req.Header.Set("Idempotency-Key", key)
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != status {
			t.Fatalf("%s returned %d, want %d: %s", path, res.Code, status, res.Body.String())
		}
		if output != nil {
			if err := json.Unmarshal(res.Body.Bytes(), output); err != nil {
				t.Fatal(err)
			}
		}
	}
	post("", "admin", "old-review", `{"kind":"review","object_id":"review","evidence":[],"reason":"obsolete"}`, http.StatusBadRequest, nil)
	post("", "reporter", "out-of-scope", `{"kind":"review","object_id":"review"}`, http.StatusForbidden, nil)
	post("", "reporter", "missing-report-evidence", `{"kind":"report","object_id":"review","evidence":[]}`, http.StatusBadRequest, nil)

	var task m.TaskView
	post("", "admin", "review", `{"kind":"review","object_id":"review"}`, http.StatusOK, &task)
	if task.Submission.Reason != "content_review" {
		t.Fatalf("review lacked automatic description: %+v", task.Submission)
	}
	oldBatch := fmt.Sprintf(`{"items":[{"id":%q,"revision":%d,"decision":{"action":"dismiss","object_id":"review","revision":1,"reason":"obsolete"}}]}`, task.ID, task.Revision)
	post("/batch-preview", "admin", "", oldBatch, http.StatusBadRequest, nil)
	post("/batch", "admin", "old-batch", oldBatch, http.StatusBadRequest, nil)
	decisionPath := "/" + task.ID + "/decisions"
	post(decisionPath, "admin", "old-decision", fmt.Sprintf(`{"revision":%d,"decision":{"action":"dismiss","object_id":"review","revision":1,"reason":"obsolete"}}`, task.Revision), http.StatusBadRequest, nil)
	post(decisionPath, "admin", "decision", fmt.Sprintf(`{"revision":%d,"decision":{"action":"dismiss","object_id":"review","revision":1,"category":"other"}}`, task.Revision), http.StatusOK, &task)
	if task.State != "applied" || task.Decision == nil || task.Decision.Action != "dismiss" || task.Decision.Category != "other" {
		t.Fatalf("reason-free decision was not applied: %+v", task)
	}
	query := m.AuditRequest{
		Principal: "admin", Scopes: []m.AuditScope{{School: "school", Group: "*", Module: "moderation"}},
		Target: "task/" + task.ID, Action: "moderation.decided.v1", Until: now.Add(time.Minute), Limit: 10,
	}
	audit, err := s.Repo.(m.AuditReader).ReadAudit(t.Context(), query)
	if err != nil || len(audit.Records) != 1 {
		t.Fatalf("missing decision audit: %+v %v", audit, err)
	}
	if got := audit.Records[0]; got.Actor != "admin" || got.Target != query.Target || got.Action != query.Action || got.Reason != "dismiss" || got.CreatedAt.IsZero() {
		t.Fatalf("unexpected decision audit: %+v", got)
	}
}
