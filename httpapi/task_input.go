package httpapi

import (
	"bytes"
	"encoding/json"

	m "github.com/StuHelper/stuhelper-moderation"
	"github.com/StuHelper/stuhelper-moderation/sdk"
)

func submissionInput(raw json.RawMessage) (m.Submission, error) {
	var discriminator struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(raw, &discriminator); err != nil {
		return m.Submission{}, m.ErrInput
	}
	if discriminator.Kind == "review" {
		var in sdk.ReviewSubmission
		if err := decodeJSON(bytes.NewReader(raw), &in); err != nil {
			return m.Submission{}, err
		}
		return m.Submission{
			ObjectID: in.ObjectId,
			Kind:     string(in.Kind),
			Category: string(value(in.Category)),
			Evidence: value(in.Evidence),
		}, nil
	}
	var in sdk.Submission
	if err := decodeJSON(bytes.NewReader(raw), &in); err != nil {
		return m.Submission{}, err
	}
	if in.Evidence == nil {
		return m.Submission{}, m.ErrInput
	}
	return m.Submission{
		ObjectID:       in.ObjectId,
		Kind:           string(in.Kind),
		Category:       string(value(in.Category)),
		Evidence:       in.Evidence,
		ProposedBody:   value(in.ProposedBody),
		PreviousTaskID: value(in.PreviousTaskId),
		Reason:         in.Reason,
	}, nil
}

func decisionInput(in sdk.DecisionInput) m.Decision {
	return m.Decision{
		Action:           string(in.Action),
		AppendID:         value(in.AppendId),
		AuthorHandle:     value(in.AuthorHandle),
		Body:             in.Body,
		Category:         string(value(in.Category)),
		EvidenceRevision: value(in.EvidenceRevision),
		ObjectID:         in.ObjectId,
		Revision:         in.Revision,
		Signed:           value(in.Signed),
		Subject:          value(in.Subject),
		TeacherIDs:       value(in.TeacherIds),
	}
}

func value[T any](v *T) T {
	if v == nil {
		var zero T
		return zero
	}
	return *v
}
