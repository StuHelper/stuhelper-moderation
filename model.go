// Package moderation owns reports, author requests and durable moderation decisions.
package moderation

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrRateLimited     = errors.New("rate_limited")
	ErrUnauthenticated = errors.New("unauthenticated")
	ErrInput           = errors.New("invalid_input")
	ErrNotFound        = errors.New("not_found")
	ErrForbidden       = errors.New("forbidden")
	ErrConflict        = errors.New("conflict")
	ErrUnavailable     = errors.New("unavailable")

	// ErrDecisionPending reports a durable operation whose result is still pending.
	ErrDecisionPending = errors.New("decision pending")
	// ErrDecisionFailed reports that resource publication ended in failure.
	ErrDecisionFailed = errors.New("publication_failed")
)

// ReasonError attaches a closed i18n-ready reason code and optional retry cooldown
// while preserving errors.Is compatibility with the underlying sentinel error.
type ReasonError struct {
	Base       error
	Reason     string
	RetryAfter int
}

func (e ReasonError) Error() string {
	if e.Base == nil {
		return e.Reason
	}
	return e.Base.Error()
}
func (e ReasonError) Unwrap() error { return e.Base }

func withReason(base error, reason string) error {
	return ReasonError{Base: base, Reason: reason}
}

type Principal struct{ Subject string }
type Object struct {
	AppendID                  string
	ID, Kind, SchoolID, Owner string
	Revision                  int64
	Visible                   bool
}
type Content interface {
	Inspect(context.Context, Principal, string) (Object, error)
	Apply(context.Context, Principal, Decision) error
}
type Access interface {
	Authorize(context.Context, Principal, string, string) error
}
type Policy struct {
	SchoolID     string   `json:"school_id"`
	Kind         string   `json:"kind"`
	Mode         string   `json:"mode"`
	BlockedTerms []string `json:"blocked_terms"`
	Revision     int64    `json:"revision"`
}
type PolicyView struct {
	Configured *Policy `json:"configured"`
	Effective  Policy  `json:"effective"`
	Source     string  `json:"source"`
}
type Submission struct {
	ResourceReceiptID string   `json:"-"`
	AppendID          string   `json:"append_id,omitempty"`
	PreviousTaskID    string   `json:"previous_task_id,omitempty"`
	ObjectID          string   `json:"object_id"`
	Kind              string   `json:"kind"`
	Category          string   `json:"category,omitempty"`
	Reason            string   `json:"reason"`
	Evidence          []string `json:"evidence"`
	ProposedBody      string   `json:"proposed_body,omitempty"`
}
type Decision struct {
	PreviousDecisionID string   `json:"-"`
	RetryGeneration    int64    `json:"-"`
	RetryActor         string   `json:"-"`
	AppendID           string   `json:"append_id,omitempty"`
	TeacherIDs         []string `json:"teacher_ids,omitzero"`
	EvidenceRevision   string   `json:"evidence_revision,omitempty"`
	ID                 string   `json:"id"`
	ObjectID           string   `json:"object_id"`
	Revision           int64    `json:"revision"`
	Action             string   `json:"action"`
	Category           string   `json:"category,omitempty"`
	Body               *string  `json:"body,omitempty"`
	Subject            string   `json:"subject,omitempty"`
	AuthorHandle       string   `json:"author_handle,omitempty"`
	Signed             bool     `json:"signed"`
	Reason             string   `json:"reason"`
}
type Task struct {
	ResourceReceiptID string     `json:"resource_receipt_id,omitempty"`
	ContentOwner      string     `json:"content_owner,omitempty"`
	ContentKind       string     `json:"content_kind,omitempty"`
	ID                string     `json:"id"`
	SchoolID          string     `json:"school_id"`
	Owner             string     `json:"owner"`
	Submission        Submission `json:"submission"`
	ObjectRevision    int64      `json:"object_revision"`
	Revision          int64      `json:"revision"`
	State             string     `json:"state"`
	CreatedAt         time.Time  `json:"created_at"`
	UpdatedAt         time.Time  `json:"updated_at"`
	Decision          *Decision  `json:"decision,omitempty"`
	DecidedBy         string     `json:"decided_by,omitempty"`
	RetriedBy         string     `json:"retried_by,omitempty"`
	DecidedAt         *time.Time `json:"decided_at,omitempty"`
	Attempts          int        `json:"attempts"`
	RetryGeneration   int64      `json:"retry_generation,omitempty"`
	AwaitingResult    bool       `json:"awaiting_result,omitempty"`
	NextAttempt       time.Time  `json:"next_attempt"`
	LeaseUntil        time.Time  `json:"lease_until"`
	ErrorCode         string     `json:"error_code,omitempty"`
}
type TaskView struct {
	RelatedWaitingCount *int       `json:"related_waiting_count,omitempty"`
	CanAppeal           bool       `json:"can_appeal,omitempty"`
	PreviousTaskID      string     `json:"previous_task_id,omitempty"`
	ContentKind         string     `json:"content_kind,omitempty"`
	ID                  string     `json:"id"`
	SchoolID            string     `json:"school_id"`
	Submission          Submission `json:"submission"`
	ObjectRevision      int64      `json:"object_revision"`
	Revision            int64      `json:"revision"`
	State               string     `json:"state"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
	Decision            *Decision  `json:"decision,omitempty"`
	ErrorCode           string     `json:"error_code,omitempty"`
}

// Signed participates in the canonical hashes of decisions and batch previews.
// Only the public view omits it, including for receipts persisted before upgrade.
func (v TaskView) MarshalJSON() ([]byte, error) {
	type plainView TaskView
	type wireDecision struct {
		Decision
		Signed *bool `json:"signed,omitempty"`
	}
	var decision *wireDecision
	if safe := publicDecision(v.Decision); safe != nil {
		decision = &wireDecision{Decision: *safe}
	}
	return json.Marshal(struct {
		plainView
		Decision *wireDecision `json:"decision,omitempty"`
	}{plainView(v), decision})
}

type Decide struct {
	Revision int64    `json:"revision"`
	Decision Decision `json:"decision"`
}
type Replay struct {
	Digest string
	TaskID string
	View   TaskView
	Until  time.Time
}
type Event struct {
	// Reason is a safe audit reason code, never user-supplied evidence or identity data.
	Reason string `json:"audit_reason,omitempty"`
	Result string `json:"audit_result,omitempty"`

	Data *ResultData

	ID, Type, Subject, SchoolID, Actor string
	Revision                           int64
	At                                 time.Time
}
type Repository interface {
	Transaction(context.Context, func(Transaction) error) error
}
type Transaction interface {
	FilteredTasks(TaskFilter) ([]Task, error)
	Lock(string) error
	Task(string) (Task, error)
	Active(owner, object, kind string) (Task, error)
	SaveTask(Task) error
	List(owner, school, state, after string, limit int) ([]Task, error)
	Ready(time.Time, int) ([]Task, error)
	Policy(school, kind string) (Policy, error)
	SavePolicy(Policy) error
	Replay(string) (Replay, error)
	SaveReplay(string, Replay) error
	Event(Event) error
}
