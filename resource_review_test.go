package moderation_test

import (
	"context"
	"errors"
	"testing"
	"time"

	m "github.com/StuHelper/stuhelper-moderation"
)

type resourceReviewContent struct {
	object   m.Object
	applied  []m.Decision
	actors   []string
	applyErr error
}

func (c *resourceReviewContent) Inspect(_ context.Context, _ m.Principal, id string) (m.Object, error) {
	if id != c.object.ID {
		return m.Object{}, m.ErrNotFound
	}
	return c.object, nil
}

func (c *resourceReviewContent) Apply(_ context.Context, p m.Principal, d m.Decision) error {
	c.applied = append(c.applied, d)
	c.actors = append(c.actors, p.Subject)
	return c.applyErr
}

func TestResourceReviewRejectsDismissWithoutChangingTask(t *testing.T) {
	s, _, _ := fixture(t)
	ctx := t.Context()
	content := &resourceReviewContent{object: m.Object{ID: "resource:version", Kind: "resource", SchoolID: "school", Owner: "author", Revision: 1}}
	s.Content = content
	admin := m.Principal{Subject: "admin"}
	task, err := s.Track(ctx, "review-publication", content.object)
	if err != nil {
		t.Fatal(err)
	}
	decision := m.Decide{Revision: task.Revision, Decision: m.Decision{ObjectID: task.Submission.ObjectID, Revision: task.ObjectRevision, Action: "dismiss", Reason: "Close task only"}}
	if _, err := s.Decide(ctx, admin, task.ID, "dismiss-without-rejecting", decision); !errors.Is(err, m.ErrInput) {
		t.Fatalf("dismiss accepted for pending publication: %v", err)
	}
	current, err := s.Get(ctx, admin, task.ID)
	if err != nil || current.State != "waiting" || current.Revision != task.Revision || current.Decision != nil {
		t.Fatalf("dismiss modified the task: %+v (%v)", current, err)
	}
}

func TestResourceReviewWaitsForPublicationAndRetriesTheSameDecision(t *testing.T) {
	s, _, now := fixture(t)
	ctx := t.Context()
	content := &resourceReviewContent{object: m.Object{ID: "resource:version", Kind: "resource", SchoolID: "school", Owner: "author", Revision: 1}, applyErr: m.ErrDecisionPending}
	s.Content = content
	s.Access = resourceReviewerAccess{}
	admin := m.Principal{Subject: "admin"}
	reviewer := m.Principal{Subject: "reviewer"}
	task, err := s.Track(ctx, "review-publication", content.object)
	if err != nil {
		t.Fatal(err)
	}
	task, err = s.Decide(ctx, admin, task.ID, "publish", m.Decide{Revision: task.Revision,
		Decision: m.Decision{ObjectID: content.object.ID, Revision: content.object.Revision, Action: "publish", Reason: "Approved"}})
	if err != nil {
		t.Fatal(err)
	}
	readResults := func() []m.ResultData {
		t.Helper()
		reader := s.Repo.(m.OutboxReader)
		events, err := reader.PendingOutbox(ctx, 20, nil)
		if err != nil {
			t.Fatal(err)
		}
		results := []m.ResultData{}
		for _, event := range events {
			if event.Type == "moderation.result.v1" {
				results = append(results, event.Data)
			}
		}
		return results
	}
	requireState := func(state, code string) m.TaskView {
		t.Helper()
		current, err := s.Get(ctx, admin, task.ID)
		if err != nil || current.State != state || current.ErrorCode != code {
			t.Fatalf("task = %+v (%v), want %s %q", current, err, state, code)
		}
		return current
	}
	if applied, err := s.Work(ctx, 10); err != nil || applied != 0 {
		t.Fatalf("process pending publication = %d, %v", applied, err)
	}
	if pending := requireState("decided", ""); pending.Revision != task.Revision || len(readResults()) != 0 {
		t.Fatal("pending publication advanced a public revision or emitted a terminal event")
	}
	*now = now.Add(25 * time.Hour)
	content.applyErr = m.ErrUnavailable
	// A restarted worker must know the resources service accepted this operation.
	s = &m.Service{Repo: s.Repo, Content: content, Access: s.Access, Clock: s.Clock}
	if applied, err := s.Work(ctx, 10); err != nil || applied != 0 {
		t.Fatalf("check pending publication after restart = %d, %v", applied, err)
	}
	if pending := requireState("decided", ""); pending.Revision != task.Revision || len(readResults()) != 0 {
		t.Fatal("an unavailable lookup reported a terminal outcome after durable acceptance")
	}
	*now = now.Add(time.Minute)
	content.applyErr = m.ErrDecisionFailed
	if applied, err := s.Work(ctx, 10); err != nil || applied != 0 {
		t.Fatalf("process failed publication = %d, %v", applied, err)
	}
	failed := requireState("failed", "publication_failed")
	if results := readResults(); len(results) != 1 || results[0].State != "failed" || results[0].DecisionID != task.Decision.ID {
		t.Fatalf("failed publication outbox = %+v", results)
	}
	retried, err := s.Retry(ctx, reviewer, task.ID, "resume-publication", failed.Revision)
	if err != nil || retried.State != "decided" {
		t.Fatalf("retry failed publication = %+v (%v)", retried, err)
	}
	if _, err := s.Retry(ctx, reviewer, task.ID, "resume-publication", failed.Revision); err != nil {
		t.Fatal(err)
	}
	content.applyErr = nil
	if applied, err := s.Work(ctx, 10); err != nil || applied != 1 {
		t.Fatalf("process successful publication = %d, %v", applied, err)
	}
	requireState("applied", "")
	if applied, err := s.Work(ctx, 10); err != nil || applied != 0 {
		t.Fatalf("redelivered terminal work = %d, %v", applied, err)
	}
	if results := readResults(); len(results) != 2 || results[1].State != "applied" || results[1].DecisionID != task.Decision.ID {
		t.Fatalf("published result outbox = %+v", results)
	}
	if len(content.applied) != 4 {
		t.Fatalf("unexpected observation count: %d", len(content.applied))
	}
	for i, decision := range content.applied {
		wantGeneration := int64(0)
		wantRetryActor := ""
		if i == 3 {
			wantGeneration = 1
			wantRetryActor = reviewer.Subject
		}
		if decision.ID != task.Decision.ID || decision.RetryGeneration != wantGeneration || decision.RetryActor != wantRetryActor || content.actors[i] != admin.Subject {
			t.Fatalf("observation %d changed decision identity or generation: %+v", i, decision)
		}
	}
}

func TestResourceReviewWithdrawalEndsTrackedAndOutOfOrderTasks(t *testing.T) {
	s, _, _ := fixture(t)
	ctx := t.Context()
	content := &resourceReviewContent{object: m.Object{ID: "resource:version", Kind: "resource", SchoolID: "school", Owner: "author", Revision: 2}}
	s.Content = content
	admin := m.Principal{Subject: "admin"}
	task, err := s.Track(ctx, "first-review", content.object)
	if err != nil {
		t.Fatal(err)
	}
	task, err = s.Decide(ctx, admin, task.ID, "publish", m.Decide{Revision: task.Revision,
		Decision: m.Decision{ObjectID: content.object.ID, Revision: content.object.Revision, Action: "publish", Reason: "Approved"}})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.WithdrawResourceReview(ctx, "first-review", content.object); err != nil {
			t.Fatal(err)
		}
	}
	cancelled, err := s.Get(ctx, admin, task.ID)
	if err != nil || cancelled.State != "cancelled" || cancelled.Revision != task.Revision+1 {
		t.Fatalf("withdraw tracked proposal = %+v (%v)", cancelled, err)
	}
	if applied, err := s.Work(ctx, 10); err != nil || applied != 0 || len(content.applied) != 0 {
		t.Fatalf("withdrawn proposal delivered a decision: %d (%v)", applied, err)
	}
	content.object.ID = "resource:replacement"
	if err := s.WithdrawResourceReview(ctx, "second-review", content.object); err != nil {
		t.Fatal(err)
	}
	other, err := s.Track(ctx, "second-review", content.object)
	if err != nil || other.State != "cancelled" || other.ID == task.ID {
		t.Fatalf("late original event resurrected cancelled work = %+v (%v)", other, err)
	}
	incorrect := content.object
	incorrect.Revision++
	if err := s.WithdrawResourceReview(ctx, "second-review", incorrect); !errors.Is(err, m.ErrConflict) {
		t.Fatalf("mismatched withdrawal did not conflict: %v", err)
	}
	items, err := s.FilteredPage(ctx, admin, m.TaskFilter{Admin: true, School: "school", State: "cancelled", Limit: 10})
	if err != nil || len(items.Items) != 2 {
		t.Fatalf("cancelled queue = %+v (%v)", items, err)
	}
}

type resourceReviewerAccess struct{ access }

func (a resourceReviewerAccess) Authorize(ctx context.Context, p m.Principal, action, school string) error {
	if p.Subject == "reviewer" && school == "school" && (action == "manage" || action == "review") {
		return nil
	}
	return a.access.Authorize(ctx, p, action, school)
}

func TestResourceReviewRejectsProposalAndAppealUsesOriginalDecision(t *testing.T) {
	s, _, _ := fixture(t)
	ctx := t.Context()
	content := &resourceReviewContent{object: m.Object{ID: "resource:version", Kind: "resource", SchoolID: "school", Owner: "author", Revision: 1}}
	s.Content = content
	s.Access = resourceReviewerAccess{}
	admin := m.Principal{Subject: "admin"}
	author := m.Principal{Subject: "author"}
	review, err := s.Track(ctx, "review-publication", content.object)
	if err != nil {
		t.Fatal(err)
	}
	review, err = s.Decide(ctx, admin, review.ID, "reject", m.Decide{Revision: review.Revision,
		Decision: m.Decision{ObjectID: content.object.ID, Revision: content.object.Revision, Action: "reject", Reason: "Pending proposal refused"}})
	if err != nil || review.State != "decided" {
		t.Fatalf("reject result before delivery = %+v (%v)", review, err)
	}
	if applied, err := s.Work(ctx, 10); err != nil || applied != 1 || len(content.applied) != 1 || content.applied[0].Action != "reject" {
		t.Fatalf("reject delivery = %d (%v), %+v", applied, err, content.applied)
	}
	rejected, err := s.Get(ctx, author, review.ID)
	if err != nil || rejected.State != "applied" || !rejected.CanAppeal {
		t.Fatalf("author rejection receipt = %+v (%v)", rejected, err)
	}
	content.object.Revision++
	appeal, err := s.Submit(ctx, author, "appeal", m.Submission{Kind: "appeal", ObjectID: content.object.ID, PreviousTaskID: review.ID, Reason: "Please reconsider", ResourceReceiptID: "resources-receipt"})
	if err != nil {
		t.Fatal(err)
	}
	decision := m.Decide{Revision: appeal.Revision,
		Decision: m.Decision{ObjectID: content.object.ID, Revision: content.object.Revision, Action: "restore", Reason: "Approved on appeal"}}
	if _, err := s.Decide(ctx, admin, appeal.ID, "restore-self", decision); !errors.Is(err, m.ErrForbidden) {
		t.Fatalf("original reviewer was allowed to decide the appeal: %v", err)
	}
	if _, err := s.Decide(ctx, m.Principal{Subject: "reviewer"}, appeal.ID, "restore", decision); err != nil {
		t.Fatal(err)
	}
	if applied, err := s.Work(ctx, 10); err != nil || applied != 1 || len(content.applied) != 2 || content.applied[1].PreviousDecisionID != review.Decision.ID {
		t.Fatalf("restore delivery = %d (%v), %+v", applied, err, content.applied)
	}
	reader := s.Repo.(m.OutboxReader)
	events, err := reader.PendingOutbox(ctx, 20, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, event := range events {
		if event.Type != "moderation.result.v1" || event.Data.TaskID != appeal.ID {
			continue
		}
		if event.Data.ResourceReceiptID != "resources-receipt" {
			t.Fatal("resource receipt missing from authorized consumer event")
		}
		return
	}
	t.Fatal("missing appeal result event")
}
