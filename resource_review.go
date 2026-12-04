package moderation

import (
	"context"
	"errors"
	"strings"
	"time"
)

func resourceActionAllowed(request, action string) bool {
	switch request {
	case "review":
		return action == "publish" || action == "reject"
	case "appeal":
		return action == "restore" || action == "dismiss"
	case "report":
		return action == "hide" || action == "delete" || action == "dismiss"
	case "delete_request":
		return action == "delete" || action == "dismiss"
	default:
		return false
	}
}

func newTrackedReview(id string, object Object, now time.Time) Task {
	return Task{
		ID: id, SchoolID: object.SchoolID, Owner: object.Owner, ContentOwner: object.Owner, ContentKind: object.Kind,
		Submission:     Submission{AppendID: object.AppendID, ObjectID: object.ID, Kind: "review", Reason: "content_review", Evidence: []string{}},
		ObjectRevision: object.Revision, Revision: 1, State: "waiting", CreatedAt: now, UpdatedAt: now,
	}
}

func matchesTrackedObject(task Task, object Object) bool {
	return task.Submission.ObjectID == object.ID && task.Submission.AppendID == object.AppendID &&
		task.SchoolID == object.SchoolID && task.ContentOwner == object.Owner && task.ContentKind == object.Kind &&
		(object.AppendID != "" || task.ObjectRevision == object.Revision)
}

// WithdrawResourceReview accepts a durable withdrawal keyed by the original Track event.
// It records the terminal state even if the original event has not reached the queue.
func (s *Service) WithdrawResourceReview(ctx context.Context, eventID string, object Object) error {
	if !keyOK(eventID) || !keyOK(object.ID) || !strings.HasPrefix(object.ID, "resource:") ||
		object.Kind != "resource" || object.AppendID != "" || !keyOK(object.SchoolID) ||
		strings.TrimSpace(object.Owner) == "" || !textOK(object.Owner, 256) || object.Revision < 1 {
		return ErrInput
	}
	id := digest([]string{"content", eventID})
	return s.tx(ctx, func(t Transaction) error {
		if err := t.Lock("object:" + object.SchoolID + ":" + object.ID); err != nil {
			return err
		}
		if err := t.Lock(id); err != nil {
			return err
		}
		now := s.now()
		task, err := t.Task(id)
		if errors.Is(err, ErrNotFound) {
			task = newTrackedReview(id, object, now)
		} else if err != nil {
			return err
		} else {
			if !matchesTrackedObject(task, object) {
				return ErrConflict
			}
			if task.State != "waiting" && task.State != "decided" && task.State != "failed" {
				return nil
			}
			task.Revision++
		}
		task.State = "cancelled"
		task.ErrorCode = ""
		task.AwaitingResult = false
		task.NextAttempt = time.Time{}
		task.LeaseUntil = time.Time{}
		task.UpdatedAt = now
		if err := t.SaveTask(task); err != nil {
			return err
		}
		return t.Event(Event{Result: "success", ID: digest([]string{"withdraw", id}), Type: "moderation.withdrawn.v1",
			Subject: "task/" + id, SchoolID: object.SchoolID, Actor: object.Owner, Revision: task.Revision, At: now})
	})
}
