package moderation_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	m "github.com/StuHelper/stuhelper-moderation"
	f "github.com/StuHelper/stuhelper-moderation/feedback"
	"github.com/StuHelper/stuhelper-moderation/httpapi"
	pg "github.com/StuHelper/stuhelper-moderation/postgres"
	"github.com/StuHelper/stuhelper-moderation/sdk"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type mailboxRoles map[string]map[string]bool

func (roles mailboxRoles) Check(_ context.Context, actor, action string) error {
	if !roles[actor][action] {
		return f.ErrDenied
	}
	return nil
}

func TestFeedbackUpdateReceiptDoesNotDiscloseMailboxDetails(t *testing.T) {
	repo, migration := database(t)
	ctx := context.Background()
	svc := &f.Service{
		Repo: &pg.FeedbackRepository{DB: repo.DB},
		Access: mailboxRoles{
			"manager": {"moderation.feedback.manage": true},
			"reader":  {"moderation.feedback.read": true},
			"operator": {"moderation.feedback.manage": true, "moderation.feedback.read": true,
				"moderation.feedback.reply": true},
		},
		Sender: &feedbackSender{state: "sent"},
	}
	msg, err := svc.Ingest(ctx, f.Input{Message: f.Message{
		Dedupe: f.Digest("receipt-test"), Sender: "sender@example.test", Subject: "Private subject",
		Body: "Private message", AuthenticationResults: "mail.example.test; spf=pass", Bytes: 15,
		Attachments: []f.Attachment{{ID: "attachment-test", Name: "private.pdf", Size: 8, ContentType: "application/pdf", Status: "rejected"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	reply, err := svc.Reply(ctx, "operator", msg.ID, "private-reply", "Private response")
	if err != nil {
		t.Fatal(err)
	}
	before, err := svc.Get(ctx, "reader", msg.ID)
	if err != nil {
		t.Fatal(err)
	}
	router := httpapi.FeedbackHandler{
		Service: svc,
		Authenticate: func(r *http.Request) (m.Principal, error) {
			return m.Principal{Subject: r.Header.Get("X-Test-Actor")}, nil
		},
	}.Routes()
	call := func(actor, method, key, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/moderation/feedback/"+msg.ID, strings.NewReader(body))
		req.Header.Set("X-Test-Actor", actor)
		req.Header.Set("Idempotency-Key", key)
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		return res
	}
	update, err := json.Marshal(f.Update{Revision: before.Revision, State: "processing", Note: "Operator note"})
	if err != nil {
		t.Fatal(err)
	}
	if got := call("reader", http.MethodPatch, "read-only-update", string(update)); got.Code != http.StatusForbidden {
		t.Fatalf("read permission permitted a write: %d", got.Code)
	}
	if got := call("manager", http.MethodGet, "", ""); got.Code != http.StatusForbidden {
		t.Fatalf("manage permission permitted detail read: %d", got.Code)
	}
	assertReceipt := func(body []byte, revision int64, state string) {
		t.Helper()
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(body, &fields); err != nil {
			t.Fatal(err)
		}
		if len(fields) != 3 || string(fields["id"]) != `"`+msg.ID+`"` || string(fields["state"]) != `"`+state+`"` {
			t.Fatalf("receipt must only contain id, revision and state: got %d fields", len(fields))
		}
		var gotRevision int64
		if err := json.Unmarshal(fields["revision"], &gotRevision); err != nil || gotRevision != revision {
			t.Fatalf("receipt revision = %d, want %d (%v)", gotRevision, revision, err)
		}
	}
	for range 2 {
		got := call("manager", http.MethodPatch, "manage-update", string(update))
		if got.Code != http.StatusOK {
			t.Fatalf("manager update: %d", got.Code)
		}
		assertReceipt(got.Body.Bytes(), before.Revision+1, "processing")
	}
	detail, err := svc.Get(ctx, "reader", msg.ID)
	if err != nil || detail.Revision != before.Revision+1 || detail.State != "processing" || detail.Note != "Operator note" || detail.Assignee != "" ||
		detail.Sender != msg.Sender || detail.Body != msg.Body || len(detail.Attachments) != 1 || len(detail.Replies) != 1 {
		t.Fatal("authorized reader did not get the stored update and private detail", err)
	}
	closeUpdate, err := json.Marshal(f.Update{Revision: detail.Revision, State: "resolved", Note: detail.Note})
	if err != nil {
		t.Fatal(err)
	}
	got := call("operator", http.MethodPatch, "read-manage-update", string(closeUpdate))
	if got.Code != http.StatusOK {
		t.Fatalf("operator update: %d", got.Code)
	}
	assertReceipt(got.Body.Bytes(), detail.Revision+1, "resolved")
	key := f.Digest("manager:update:" + msg.ID + ":manage-update")
	assertStoredReceipt := func() {
		t.Helper()
		var stored []byte
		if err := migration.QueryRow(`SELECT data FROM moderation.feedback_receipts WHERE key=$1`, key).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		assertReceipt(stored, before.Revision+1, "processing")
	}
	assertStoredReceipt()
	legacyData, err := json.Marshal(detail)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := migration.Exec(`UPDATE moderation.feedback_receipts SET data=$1 WHERE key=$2`, string(legacyData), key); err != nil {
		t.Fatal(err)
	}
	if _, err := migration.Exec(pg.Schema); err != nil {
		t.Fatal(err)
	}
	assertStoredReceipt()
	got = call("manager", http.MethodPatch, "manage-update", string(update))
	if got.Code != http.StatusOK {
		t.Fatalf("manager replay after receipt migration: %d", got.Code)
	}
	assertReceipt(got.Body.Bytes(), before.Revision+1, "processing")
	seenReply, err := svc.Reply(ctx, "operator", msg.ID, "private-reply", "Private response")
	if err != nil || seenReply.ID != reply.ID || seenReply.State != "sent" {
		t.Fatalf("reply replay was changed by the update receipt migration: %v", err)
	}
}

type multiOperatorFeedbackAccess struct{}

func (multiOperatorFeedbackAccess) Check(_ context.Context, actor, action string) error {
	if actor == "alice" || actor == "bob" || actor == "operator" {
		return nil
	}
	return f.ErrDenied
}

func TestFeedbackUpdateRequiresVerifiedTaskBeforeLinking(t *testing.T) {
	repo, _ := database(t)
	ctx := t.Context()
	svc := &f.Service{Repo: &pg.FeedbackRepository{DB: repo.DB}, Access: multiOperatorFeedbackAccess{}}
	message, err := svc.Ingest(ctx, f.Input{Message: f.Message{
		Dedupe: f.Digest("feedback-related-task"), Sender: "sender@example.test", Subject: "Feedback", Body: "Synthetic message", Bytes: 24,
	}})
	if err != nil {
		t.Fatal(err)
	}
	taskID := "nonexistent-task"
	update := f.Update{Revision: message.Revision, State: "processing", RelatedTaskID: &taskID}
	if _, err := svc.Update(ctx, "alice", message.ID, "link-without-task-provider", update); !errors.Is(err, f.ErrUnavailable) {
		t.Fatalf("link without a task reader: %v", err)
	}
	current, err := svc.Get(ctx, "alice", message.ID)
	if err != nil || current.Revision != message.Revision || current.RelatedTaskID != "" || current.State != "new" {
		t.Fatalf("failed task link changed the mailbox ticket: rev=%d task=%q state=%s (%v)", current.Revision, current.RelatedTaskID, current.State, err)
	}
}

func TestFeedbackHTTPHandlerAssignmentRelatedLinksAndSpamReplyGuard(t *testing.T) {
	repo, migration := database(t)
	clock := time.Date(2026, 11, 18, 4, 0, 0, 0, time.UTC)
	blobs := &feedbackBlobs{values: map[string][]byte{}}
	sender := &feedbackSender{state: "sent"}
	relatedTask := "task-123"
	relatedObj := "review-42"
	svc := &f.Service{
		Repo:   &pg.FeedbackRepository{DB: repo.DB},
		Access: multiOperatorFeedbackAccess{},
		Blobs:  blobs,
		Sender: sender,
		Now:    func() time.Time { return clock },
		LookupTask: func(_ context.Context, actor, id string) (string, error) {
			if actor != "alice" || id != relatedTask {
				return "", f.ErrNotFound
			}
			return relatedObj, nil
		},
	}
	ctx := context.Background()

	// Ingest two messages: one suspicious HTML attachment mail, one clean mail.
	htmlPayload := []byte("<script>alert('xss')</script>")
	msgSuspicious, err := svc.Ingest(ctx, f.Input{
		Message: f.Message{
			Dedupe:                f.Digest("msg-suspicious"),
			Sender:                "spoof@example.test",
			Subject:               "Suspicious Copyright Notice",
			Body:                  "Claim body",
			AuthenticationResults: "example.test; spf=fail",
			Suspicious:            true,
			Bytes:                 int64(len(htmlPayload) + 10),
			Attachments: []f.Attachment{{
				ID:          "att-html",
				Name:        "proof.html",
				ContentType: "text/html",
				Size:        int64(len(htmlPayload)),
				Status:      "stored",
			}},
		},
		Parts: map[string][]byte{"att-html": htmlPayload},
	})
	if err != nil {
		t.Fatal(err)
	}
	msgNormal, err := svc.Ingest(ctx, f.Input{
		Message: f.Message{
			Dedupe:                f.Digest("msg-normal"),
			Sender:                "teacher@example.edu",
			Subject:               "Wrong course instructor attribution",
			Body:                  "Please check review-42",
			AuthenticationResults: "example.edu; spf=pass; dkim=pass",
			Suspicious:            false,
			Bytes:                 30,
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(httpapi.FeedbackHandler{
		Service: svc,
		Authenticate: func(r *http.Request) (m.Principal, error) {
			return m.Principal{Subject: r.Header.Get("X-Test-Actor")}, nil
		},
	}.Routes())
	defer srv.Close()

	client, err := sdk.NewClientWithResponses(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	asActor := func(actor string) sdk.RequestEditorFn {
		return func(_ context.Context, r *http.Request) error {
			r.Header.Set("X-Test-Actor", actor)
			return nil
		}
	}
	readDetails := func(actor string) *sdk.Feedback {
		t.Helper()
		res, err := client.GetFeedbackWithResponse(ctx, msgNormal.ID, asActor(actor))
		if err != nil || res.StatusCode() != 200 || res.JSON200 == nil {
			t.Fatalf("read from mailbox failed: %v %+v", err, res)
		}
		return res.JSON200
	}

	// 1. Unauthorized school-only operator gets 403.
	deniedResp, err := client.ListFeedbackWithResponse(ctx, &sdk.ListFeedbackParams{}, asActor("school-mod"))
	if err != nil || deniedResp.StatusCode() != 403 {
		t.Fatalf("expected 403 for unauthorized operator, got %v %+v", err, deniedResp)
	}

	// 2. Filter unassigned (?assignee="") returns both new tickets; suspicious=true returns only msgSuspicious.
	empty := ""
	unassignedResp, err := client.ListFeedbackWithResponse(ctx, &sdk.ListFeedbackParams{Assignee: &empty}, asActor("alice"))
	if err != nil || unassignedResp.StatusCode() != 200 || unassignedResp.JSON200 == nil || len(unassignedResp.JSON200.Items) != 2 {
		t.Fatalf("unassigned filter failed: %v %+v", err, unassignedResp)
	}
	suspiciousTrue := true
	suspResp, err := client.ListFeedbackWithResponse(ctx, &sdk.ListFeedbackParams{Suspicious: &suspiciousTrue}, asActor("alice"))
	if err != nil || suspResp.StatusCode() != 200 || suspResp.JSON200 == nil || len(suspResp.JSON200.Items) != 1 || suspResp.JSON200.Items[0].Id != msgSuspicious.ID {
		t.Fatalf("suspicious filter failed: %v %+v", err, suspResp)
	}

	// 3. Alice explicitly claims msgNormal and links a related task and object.
	claim := true
	unreadable, err := client.UpdateFeedbackWithResponse(ctx, msgNormal.ID, &sdk.UpdateFeedbackParams{IdempotencyKey: "link-unreadable"}, sdk.FeedbackUpdate{
		Revision: 1, State: sdk.FeedbackUpdateState("processing"), RelatedTaskId: &relatedTask,
	}, asActor("bob"))
	if err != nil || unreadable.StatusCode() != 404 || readDetails("alice").Revision != 1 {
		t.Fatalf("unreadable task affected feedback ticket: %v %+v", err, unreadable)
	}
	claimedResp, err := client.UpdateFeedbackWithResponse(ctx, msgNormal.ID, &sdk.UpdateFeedbackParams{IdempotencyKey: "claim-0001"}, sdk.FeedbackUpdate{
		Revision:      1,
		State:         sdk.FeedbackUpdateState("processing"),
		Note:          "Verifying course instructor",
		Claim:         &claim,
		RelatedTaskId: &relatedTask,
	}, asActor("alice"))
	if err != nil || claimedResp.StatusCode() != 200 || claimedResp.JSON200 == nil {
		t.Fatalf("alice claim failed: %v %+v", err, claimedResp)
	}
	details := readDetails("alice")
	if details.Assignee != "alice" ||
		details.RelatedTaskId == nil || *details.RelatedTaskId != relatedTask ||
		details.RelatedObjectId == nil || *details.RelatedObjectId != relatedObj {
		t.Fatalf("unexpected claimed state: %+v", details)
	}
	claimAssigned, err := client.UpdateFeedbackWithResponse(ctx, msgNormal.ID, &sdk.UpdateFeedbackParams{IdempotencyKey: "claim-assigned"}, sdk.FeedbackUpdate{
		Revision: details.Revision, State: sdk.FeedbackUpdateState("processing"), Claim: &claim,
	}, asActor("bob"))
	if err != nil || claimAssigned.StatusCode() != 409 || readDetails("alice").Assignee != "alice" {
		t.Fatalf("claim overwrote the current assignee: %v %+v", err, claimAssigned)
	}
	nilAssignment := ""
	invalidClaim, err := client.UpdateFeedbackWithResponse(ctx, msgNormal.ID, &sdk.UpdateFeedbackParams{IdempotencyKey: "claim-invalid"}, sdk.FeedbackUpdate{
		Revision: details.Revision, State: sdk.FeedbackUpdateState("processing"), Claim: &claim, Assignee: &nilAssignment,
	}, asActor("alice"))
	if err != nil || invalidClaim.StatusCode() != 400 || readDetails("alice").Revision != details.Revision {
		t.Fatalf("claim accepted an explicit assignee: %v %+v", err, invalidClaim)
	}

	// 4. Bob updates note without passing assignee -> retains Alice as assignee!
	noteResp, err := client.UpdateFeedbackWithResponse(ctx, msgNormal.ID, &sdk.UpdateFeedbackParams{IdempotencyKey: "note-0002"}, sdk.FeedbackUpdate{
		Revision: claimedResp.JSON200.Revision,
		State:    sdk.FeedbackUpdateState("processing"),
		Note:     "Confirmed enrollment record",
	}, asActor("bob"))
	if err != nil || noteResp.StatusCode() != 200 || noteResp.JSON200 == nil || readDetails("bob").Assignee != "alice" {
		t.Fatalf("updating note overwrote assignee: %v %+v", err, noteResp)
	}

	// 5. Alice explicitly transfers to Bob, then Bob unassigns (assignee="").
	bob := "bob"
	transferResp, err := client.UpdateFeedbackWithResponse(ctx, msgNormal.ID, &sdk.UpdateFeedbackParams{IdempotencyKey: "xfer-0003"}, sdk.FeedbackUpdate{
		Revision: noteResp.JSON200.Revision,
		State:    sdk.FeedbackUpdateState("processing"),
		Note:     "Handing off to Bob",
		Assignee: &bob,
	}, asActor("alice"))
	if err != nil || transferResp.StatusCode() != 200 || transferResp.JSON200 == nil || readDetails("alice").Assignee != "bob" {
		t.Fatalf("transfer to bob failed: %v %+v", err, transferResp)
	}
	bobList, err := client.ListFeedbackWithResponse(ctx, &sdk.ListFeedbackParams{Assignee: &bob}, asActor("bob"))
	if err != nil || bobList.StatusCode() != 200 || len(bobList.JSON200.Items) != 1 || bobList.JSON200.Items[0].Id != msgNormal.ID {
		t.Fatalf("assignee=bob filter failed: %v %+v", err, bobList)
	}

	unassignResp, err := client.UpdateFeedbackWithResponse(ctx, msgNormal.ID, &sdk.UpdateFeedbackParams{IdempotencyKey: "unassign-0004"}, sdk.FeedbackUpdate{
		Revision:      transferResp.JSON200.Revision,
		State:         sdk.FeedbackUpdateState("new"),
		Note:          "Back to queue",
		Assignee:      &empty,
		RelatedTaskId: &empty,
	}, asActor("bob"))
	if err != nil || unassignResp.StatusCode() != 200 || unassignResp.JSON200 == nil {
		t.Fatalf("unassign failed: %v %+v", err, unassignResp)
	}
	if current := readDetails("bob"); current.Assignee != "" || current.RelatedTaskId != nil || current.RelatedObjectId != nil {
		t.Fatal("unassignment or unlink was not saved")
	}

	// 6. Spam reply protection: mark msgSuspicious as spam -> Reply is blocked (409) without calling SMTP Sender!
	spamUpdate, err := client.UpdateFeedbackWithResponse(ctx, msgSuspicious.ID, &sdk.UpdateFeedbackParams{IdempotencyKey: "mark-spam-1"}, sdk.FeedbackUpdate{
		Revision: 1,
		State:    sdk.FeedbackUpdateState("spam"),
		Note:     "SPF failed, suspicious sender",
	}, asActor("alice"))
	if err != nil || spamUpdate.StatusCode() != 200 {
		t.Fatalf("mark spam failed: %v %+v", err, spamUpdate)
	}
	blockedReply, err := client.ReplyFeedbackWithResponse(ctx, msgSuspicious.ID, &sdk.ReplyFeedbackParams{IdempotencyKey: "spam-reply-1"}, sdk.FeedbackReplyInput{
		Body: "Accidental reply to spam",
	}, asActor("alice"))
	if err != nil || blockedReply.StatusCode() != 409 || sender.calls != 0 {
		t.Fatalf("expected 409 blocking reply to spam without SMTP call, got status=%d calls=%d err=%v", blockedReply.StatusCode(), sender.calls, err)
	}

	// Moving out of spam to processing allows explicit reply.
	reopenResp, err := client.UpdateFeedbackWithResponse(ctx, msgSuspicious.ID, &sdk.UpdateFeedbackParams{IdempotencyKey: "reopen-spam-1"}, sdk.FeedbackUpdate{
		Revision: spamUpdate.JSON200.Revision,
		State:    sdk.FeedbackUpdateState("processing"),
		Note:     "Manually verified legitimate sender",
	}, asActor("alice"))
	if err != nil || reopenResp.StatusCode() != 200 {
		t.Fatalf("reopen failed: %v %+v", err, reopenResp)
	}
	okReply, err := client.ReplyFeedbackWithResponse(ctx, msgSuspicious.ID, &sdk.ReplyFeedbackParams{IdempotencyKey: "valid-reply-1"}, sdk.FeedbackReplyInput{
		Body: "Official response",
	}, asActor("alice"))
	if err != nil || okReply.StatusCode() != 200 || okReply.JSON200 == nil || okReply.JSON200.State != sdk.FeedbackReplyState("sent") || sender.calls != 1 {
		t.Fatalf("reply after moving to processing failed: %v %+v", err, okReply)
	}

	// 7. Attachment download enforces security headers against HTML/SVG sniffing and logs feedback.download only for existing attachments.
	missingAtt, err := client.DownloadFeedbackAttachmentWithResponse(ctx, msgSuspicious.ID, "missing-part", asActor("alice"))
	if err != nil || missingAtt.StatusCode() != 404 {
		t.Fatalf("expected 404 on missing attachment, got %v %+v", err, missingAtt)
	}
	dlResp, err := client.DownloadFeedbackAttachmentWithResponse(ctx, msgSuspicious.ID, "att-html", asActor("alice"))
	if err != nil || dlResp.StatusCode() != 200 || !bytes.Equal(dlResp.Body, htmlPayload) {
		t.Fatalf("attachment download failed: %v %+v", err, dlResp)
	}
	hdr := dlResp.HTTPResponse.Header
	if hdr.Get("Content-Type") != "application/octet-stream" ||
		hdr.Get("X-Content-Type-Options") != "nosniff" ||
		hdr.Get("Content-Security-Policy") != "sandbox" ||
		hdr.Get("Content-Disposition") != `attachment; filename="feedback-attachment"` {
		t.Fatalf("missing mandatory attachment security headers: %+v", hdr)
	}

	var downloadAudits int
	if err = migration.QueryRow(`SELECT count(*) FROM moderation.audit WHERE action='feedback.download'`).Scan(&downloadAudits); err != nil || downloadAudits != 1 {
		t.Fatalf("expected 1 feedback.download audit record, got %d (%v)", downloadAudits, err)
	}
	// A storage error after a partial write must be visible to a real HTTP client.
	svc.Blobs = interruptedAttachment{blobs}
	if partial, err := client.DownloadFeedbackAttachmentWithResponse(ctx, msgSuspicious.ID, "att-html", asActor("alice")); err == nil {
		t.Fatalf("client accepted truncated download: %v", partial.StatusCode())
	}
}

type interruptedAttachment struct{ *feedbackBlobs }

func (interruptedAttachment) Download(_ context.Context, _ string, w io.Writer) error {
	if _, err := w.Write([]byte("part")); err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}
