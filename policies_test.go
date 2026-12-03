package moderation_test

import (
	"context"
	"errors"
	"testing"

	m "github.com/StuHelper/stuhelper-moderation"
	"github.com/StuHelper/stuhelper-moderation/postgres"
)

func TestEffectivePolicyAndAdminInitiatedReviewAreScoped(t *testing.T) {
	s, _, _ := fixture(t)
	ctx := context.Background()
	admin := m.Principal{Subject: "admin"}
	view, err := s.GetPolicy(ctx, admin, "school", "course")
	if err != nil || view.Configured != nil || view.Source != "default" || view.Effective.Mode != "published" || view.Effective.BlockedTerms == nil {
		t.Fatal(view, err)
	}
	if _, err = s.GetPolicy(ctx, m.Principal{Subject: "author"}, "school", "course"); !errors.Is(err, m.ErrForbidden) {
		t.Fatal("policy leaked", err)
	}
	if err = s.SetPolicy(ctx, admin, "change", m.Policy{SchoolID: "school", Kind: "course", Mode: "pending", BlockedTerms: []string{}}); err != nil {
		t.Fatal(err)
	}
	view, err = s.GetPolicy(ctx, admin, "school", "course")
	if err != nil || view.Configured == nil || view.Configured.Revision != 1 || view.Source != "school" || view.Effective.Mode != "pending" {
		t.Fatal(view, err)
	}
	request := m.Submission{ObjectID: "review", Kind: "review", Reason: "Moderator initiated inspection", Evidence: []string{}}
	if _, err = s.Submit(ctx, m.Principal{Subject: "author"}, "init", request); !errors.Is(err, m.ErrForbidden) {
		t.Fatal("ordinary author opened an admin task", err)
	}
	task, err := s.Submit(ctx, admin, "init", request)
	if err != nil || task.State != "waiting" || task.Submission.Kind != "review" {
		t.Fatal(task, err)
	}
	retry, err := s.Submit(ctx, admin, "init", request)
	if err != nil || retry.ID != task.ID || retry.Revision != task.Revision {
		t.Fatal("task retry duplicated", retry, err)
	}
	if _, err = s.GetPolicy(ctx, admin, "other-school", "course"); !errors.Is(err, m.ErrForbidden) {
		t.Fatal("policy school boundary missing", err)
	}
}

func TestResourcePolicyDefaultsToReviewAndUsesScopedQueue(t *testing.T) {
	s, _, _ := fixture(t)
	ctx := context.Background()
	admin := m.Principal{Subject: "admin"}
	v, e := s.GetPolicy(ctx, admin, "school", "resource")
	if e != nil || v.Effective.Mode != "pending" {
		t.Fatal(v, e)
	}
	mode, e := s.Check(ctx, "school", "resource", "A title", "A description")
	if e != nil || mode != "pending" {
		t.Fatal(mode, e)
	}
	if e = s.SetPolicy(ctx, admin, "resource-policy", m.Policy{SchoolID: "school", Kind: "resource", Mode: "pending", BlockedTerms: []string{"blocked term"}}); e != nil {
		t.Fatal(e)
	}
	if mode, e = s.Check(ctx, "school", "resource", "blocked term", ""); e != nil || mode != "blocked" {
		t.Fatal(mode, e)
	}
	tracked, e := s.Track(ctx, "resource-event", m.Object{ID: "resource:version1", Kind: "resource", SchoolID: "school", Owner: "author", Revision: 1})
	if e != nil {
		t.Fatal(e)
	}
	again, e := s.Track(ctx, "resource-event", m.Object{ID: "resource:version1", Kind: "resource", SchoolID: "school", Owner: "author", Revision: 1})
	if e != nil || again.ID != tracked.ID {
		t.Fatal(again, e)
	}
	rows, e := s.FilteredList(ctx, admin, m.TaskFilter{School: "school", ContentKind: "resource", Admin: true, Limit: 20})
	if e != nil || len(rows) != 1 || rows[0].ID != tracked.ID {
		t.Fatal(rows, e)
	}
	if _, e = s.FilteredList(ctx, m.Principal{Subject: "author"}, m.TaskFilter{School: "school", ContentKind: "resource", Admin: true, Limit: 20}); !errors.Is(e, m.ErrForbidden) {
		t.Fatal(e)
	}
	if _, e = s.FilteredList(ctx, admin, m.TaskFilter{School: "other-school", ContentKind: "resource", Admin: true, Limit: 20}); !errors.Is(e, m.ErrForbidden) {
		t.Fatal(e)
	}
}

func TestResourcePolicyCanOnlyConfigureBlockedTerms(t *testing.T) {
	repo, migration := database(t)
	s := &m.Service{Repo: repo, Access: access{}}
	ctx := context.Background()
	admin := m.Principal{Subject: "admin"}
	for _, mode := range []string{"published", "review"} {
		policy := m.Policy{SchoolID: "school", Kind: "resource", Mode: mode, BlockedTerms: []string{"blocked"}}
		if err := s.SetPolicy(ctx, admin, "resource-policy", policy); !errors.Is(err, m.ErrInput) {
			t.Fatalf("resource mode %s accepted: %v", mode, err)
		}
		if _, err := s.PreviewPolicy(ctx, admin, m.PolicyPreviewInput{SchoolID: "school", Kind: "resource", Mode: &mode, Body: "Allowed"}); !errors.Is(err, m.ErrInput) {
			t.Fatalf("unsupported resource mode previewed: %s (%v)", mode, err)
		}
	}
	stored, err := s.GetPolicy(ctx, admin, "school", "resource")
	if err != nil || stored.Configured != nil {
		t.Fatalf("unsupported policy was persisted: %+v %v", stored, err)
	}
	preview, err := s.PreviewPolicy(ctx, admin, m.PolicyPreviewInput{SchoolID: "school", Kind: "resource", Body: "Blocked sample", BlockedTerms: []string{"blocked"}})
	if err != nil || preview.EffectiveMode != "pending" || preview.Result != "blocked" {
		t.Fatalf("resource preview = %+v (%v)", preview, err)
	}
	if err := s.Repo.Transaction(ctx, func(tx m.Transaction) error {
		return tx.SavePolicy(m.Policy{SchoolID: "school", Kind: "resource", Mode: "review", BlockedTerms: []string{"sample"}, Revision: 3})
	}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := migration.Exec(postgres.Schema); err != nil {
			t.Fatal(err)
		}
	}
	stored, err = s.GetPolicy(ctx, admin, "school", "resource")
	if err != nil || stored.Effective.Mode != "pending" || stored.Effective.Revision != 4 {
		t.Fatalf("persisted resource policy migration = %+v (%v)", stored, err)
	}
	if decision, err := s.Check(ctx, "school", "resource", "Title", "sample"); err != nil || decision != "blocked" {
		t.Fatalf("persisted blocked term lost: %s (%v)", decision, err)
	}
}
