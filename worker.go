package moderation

import (
	"context"
	"errors"
	"time"
)

// Work delivers decisions outside transactions. The content module deduplicates by decision ID.
func (s *Service) Work(ctx context.Context, limit int) (int, error) {
	if limit < 1 || limit > 50 {
		return 0, ErrInput
	}
	var tasks []Task
	err := s.tx(ctx, func(t Transaction) error { var e error; tasks, e = t.Ready(s.now(), limit); return e })
	if err != nil {
		return 0, err
	}
	done := 0
	for _, candidate := range tasks {
		if err := ctx.Err(); err != nil {
			return done, err
		}
		var task Task
		var decision Decision
		claimed := false
		err = s.tx(ctx, func(t Transaction) error {
			if e := t.Lock(candidate.ID); e != nil {
				return e
			}
			var e error
			task, e = t.Task(candidate.ID)
			if e != nil {
				return e
			}
			if task.State != "decided" || task.NextAttempt.After(s.now()) || task.LeaseUntil.After(s.now()) {
				return nil
			}
			if task.Decision == nil {
				return ErrUnavailable
			}
			decision = *task.Decision
			decision.RetryGeneration = task.RetryGeneration
			if task.ContentKind == "resource" && task.Submission.Kind == "appeal" {
				prior, err := t.Task(task.Submission.PreviousTaskID)
				if err != nil {
					return err
				}
				if prior.Decision == nil {
					return ErrUnavailable
				}
				decision.PreviousDecisionID = prior.Decision.ID
			}
			task.LeaseUntil = s.now().Add(30 * time.Second)
			task.Attempts++
			claimed = true
			return t.SaveTask(task)
		})
		if err != nil {
			return done, err
		}
		if !claimed {
			continue
		}
		callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		actor := task.DecidedBy
		if task.ContentKind == "resource" {
			decision.RetryActor = task.RetriedBy
		} else if task.RetriedBy != "" {
			actor = task.RetriedBy
		}
		applyErr := s.applyDecision(callCtx, task.ContentKind, Principal{Subject: actor}, decision)
		cancel()
		// Persist the outcome even if shutdown canceled ctx after Apply executed.
		persistCtx, persistCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		err = s.tx(persistCtx, func(t Transaction) error {
			if e := t.Lock("object:" + task.SchoolID + ":" + task.Submission.ObjectID); e != nil {
				return e
			}
			if e := t.Lock(task.ID); e != nil {
				return e
			}
			current, e := t.Task(task.ID)
			if e != nil {
				return e
			}
			if current.Revision != task.Revision || current.Attempts != task.Attempts || current.State != "decided" {
				return nil
			}
			now := s.now()
			current.LeaseUntil = time.Time{}
			permanentFailure := errors.Is(applyErr, ErrDecisionFailed) || errors.Is(applyErr, ErrConflict) || errors.Is(applyErr, ErrNotFound) || errors.Is(applyErr, ErrForbidden)
			if errors.Is(applyErr, ErrDecisionPending) || current.AwaitingResult && applyErr != nil && !permanentFailure {
				current.AwaitingResult = true
				current.NextAttempt = now.Add(30 * time.Second)
				if current.ErrorCode != "" {
					current.ErrorCode = ""
					current.UpdatedAt = now
					current.Revision++
				}
				return t.SaveTask(current)
			}
			current.AwaitingResult = false
			current.UpdatedAt = now
			current.Revision++
			if applyErr == nil {
				current.State = "applied"
				current.ErrorCode = ""
				done++
			} else if permanentFailure {
				current.State = "failed"
				current.ErrorCode = errorCode(applyErr)
			} else {
				current.ErrorCode = "unavailable"
				delay := 5 * time.Second
				for i := 1; i < current.Attempts && delay < time.Hour; i++ {
					delay *= 2
				}
				if delay > time.Hour {
					delay = time.Hour
				}
				current.NextAttempt = now.Add(delay)
				if current.DecidedAt == nil || now.Sub(*current.DecidedAt) >= 24*time.Hour {
					current.State = "failed"
				}
			}
			if e := t.SaveTask(current); e != nil {
				return e
			}
			if current.State == "applied" {
				if e := s.recordResult(t, current); e != nil {
					return e
				}
				return s.resolveRelatedReports(t, current)
			}
			if current.State == "failed" {
				return s.recordResult(t, current)
			}
			return nil
		})
		persistCancel()
		if err != nil {
			return done, err
		}
	}
	return done, nil
}
