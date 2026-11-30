package application

import (
	"context"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/auth"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/errx"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/operatorwrite"
	"github.com/abigotado/agent-clis/youtrack-agent-cli/internal/profile"
)

// capabilityPlan is a prepared operator plan plus the ways to hit its gates
// again after a capability change.
type capabilityPlan struct {
	service  *Service
	planID   string
	prepare  func() error // prepare again from the snapshot taken before the change
	apply    func() error
	posts    func() int
	consumed func() bool
}

func commentPlan(t *testing.T) capabilityPlan {
	t.Helper()
	f := newOperatorFixture(t)
	snapshot, err := f.service.SnapshotOperatorWrite(t.Context(), OperatorSnapshotInput{Profile: "work", Kind: "comment.add", IssueID: "APP-12"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(snapshot.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	input := OperatorPrepareInput{Profile: "work", SnapshotJSON: raw, RequestJSON: []byte(`{"kind":"comment.add","comment_text":"hello"}`)}
	plan, err := f.service.PrepareOperatorWrite(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	return capabilityPlan{
		service: f.service, planID: plan.PlanID,
		prepare: func() error { _, err := f.service.PrepareOperatorWrite(t.Context(), input); return err },
		apply: func() error {
			_, err := f.service.ApplyOperatorWrite(t.Context(), OperatorApplyInput{Profile: "work", PlanID: plan.PlanID, ConfirmIntent: plan.IntentSHA256, Yes: true})
			return err
		},
		posts: func() int { return int(f.posts.Load()) },
		consumed: func() bool {
			record, err := f.service.OperatorWrites.Get(t.Context(), plan.PlanID)
			return err != nil || record.NonReplayable()
		},
	}
}

func createPlan(t *testing.T, fields []OperatorFieldSelection, capabilities ...profile.Capability) capabilityPlan {
	t.Helper()
	f := newCreateUserFixture(t, capabilities...)
	snapshot, err := f.snapshot(fields)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := f.prepareFrom(snapshot, createRequestJSON)
	if err != nil {
		t.Fatal(err)
	}
	return capabilityPlan{
		service: f.service, planID: plan.PlanID,
		prepare:  func() error { _, err := f.prepareFrom(snapshot, createRequestJSON); return err },
		apply:    func() error { _, err := f.apply(plan); return err },
		posts:    f.posts,
		consumed: func() bool { return f.record(plan.PlanID).NonReplayable() },
	}
}

func TestNarrowedCapabilityFailsClosedBeforeCredentials(t *testing.T) {
	userField := []OperatorFieldSelection{{FieldName: "Assignee", ValueName: "carol"}}
	createAndUpdate := []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueCreate, profile.CapabilityIssueUpdate}
	tests := []struct {
		name        string
		build       func(t *testing.T) capabilityPlan
		target      []profile.Capability
		wantReason  string
		wantCode    errx.Code
		wantMessage string
	}{
		{"issue.create plan after issue-create is narrowed away", func(t *testing.T) capabilityPlan {
			return createPlan(t, createStageFields, createAndUpdate...)
		}, []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueUpdate}, "OPERATOR_CAPABILITY_REQUIRED", errx.CodePermission, ""},
		{"issue.create plan with a user field after only issue-create-user-fields is narrowed away", func(t *testing.T) capabilityPlan {
			return createPlan(t, userField)
		}, []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueCreate}, "OPERATOR_CAPABILITY_REQUIRED", errx.CodePermission, "issue-create-user-fields"},
		{"comment.add plan after an unrelated capability is narrowed away", commentPlan,
			[]profile.Capability{profile.CapabilityRead, profile.CapabilityCommentAdd}, "OPERATOR_BINDING_STALE", errx.CodeConflict, ""},
		{"comment.add plan after the profile is widened", commentPlan,
			capsWidePlusEdit(), "OPERATOR_BINDING_STALE", errx.CodeConflict, ""},
		{"issue.create plan after the profile is widened", func(t *testing.T) capabilityPlan {
			return createPlan(t, createStageFields, profile.CapabilityRead, profile.CapabilityIssueCreate)
		}, []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueCreate, profile.CapabilityIssueUpdate}, "OPERATOR_BINDING_STALE", errx.CodeConflict, ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			plan := test.build(t)
			credentials, network := &trapCredentials{}, &trapTransport{}
			plan.service.Credentials, plan.service.HTTP = credentials, network

			if _, err := plan.service.SetProfileCapabilities(t.Context(), "work", test.target, true); err != nil {
				t.Fatal(err)
			}

			for gate, call := range map[string]func() error{"prepare from the old snapshot": plan.prepare, "apply": plan.apply} {
				err := call()
				typed := requireCapabilityError(t, err, test.wantReason, test.wantCode)
				if !strings.Contains(typed.Message, test.wantMessage) {
					t.Errorf("%s message=%q, want it to name %q", gate, typed.Message, test.wantMessage)
				}
			}
			if credentials.calls != 0 || network.calls != 0 || plan.posts() != 0 {
				t.Fatalf("credentials=%d network=%d posts=%d, want the gate to stop before all of them", credentials.calls, network.calls, plan.posts())
			}
			if plan.consumed() {
				t.Fatal("a refused apply consumed the plan")
			}
		})
	}
}

func capsWidePlusEdit() []profile.Capability {
	return []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueUpdate, profile.CapabilityCommentAdd, profile.CapabilityIssueEdit}
}

type loadCountingCredentials struct {
	auth.CredentialAccessStore
	loads int
}

func (store *loadCountingCredentials) Load(ctx context.Context, name string) (auth.Credential, error) {
	store.loads++
	return store.CredentialAccessStore.Load(ctx, name)
}

// A capability change stales every plan of the profile, including a consumed
// one that still needs reconciling. Setting the exact previous list back must
// restore the binding, because the policy revision is never bumped.
func TestRestoringPreviousCapabilitiesReenablesReconcile(t *testing.T) {
	f := newOperatorFixture(t)
	p := f.prepareMarkerComment(t)
	attempt, err := f.service.OperatorWrites.Claim(t.Context(), p.PlanID, p.IntentSHA256, f.service.currentTime())
	if err != nil {
		t.Fatal(err)
	}
	f.commentText = p.Plan.Request.CommentText
	f.comments = []map[string]any{}
	if _, err := f.service.OperatorWrites.Finalize(t.Context(), p.PlanID, attempt, operatorwrite.Result{State: operatorwrite.StateUnknown, Code: "WRITE_OUTCOME_UNKNOWN", RemoteID: "4-1"}, f.service.currentTime()); err != nil {
		t.Fatal(err)
	}
	original, err := f.service.Profiles.Get(t.Context(), "work")
	if err != nil {
		t.Fatal(err)
	}
	policyBefore, err := f.service.Policies.Get(t.Context(), "work")
	if err != nil {
		t.Fatal(err)
	}
	reconcile := func() (OperatorWriteInfo, error) {
		return f.service.ReconcileOperatorWrite(t.Context(), OperatorReconcileInput{Profile: "work", PlanID: p.PlanID, Limit: 2, Offset: 7})
	}
	realCredentials, realHTTP := f.service.Credentials, f.service.HTTP
	credentials, network := &trapCredentials{}, &trapTransport{}
	f.service.Credentials, f.service.HTTP = credentials, network

	if _, err := f.service.SetProfileCapabilities(t.Context(), "work", capsWidePlusEdit(), true); err != nil {
		t.Fatal(err)
	}
	_, err = reconcile()
	requireCapabilityError(t, err, "OPERATOR_BINDING_STALE", errx.CodeConflict)
	if credentials.calls != 0 || network.calls != 0 {
		t.Fatalf("stale reconcile touched credentials=%d network=%d", credentials.calls, network.calls)
	}
	if record, err := f.service.OperatorWrites.Get(t.Context(), p.PlanID); err != nil || record.State != operatorwrite.StateUnknown {
		t.Fatalf("stale reconcile changed the record: %#v %v", record, err)
	}

	// Removing the kind's own capability fails closed with the capability
	// error, not the generic stale binding, and still before any credential.
	narrowed := []profile.Capability{profile.CapabilityRead, profile.CapabilityIssueUpdate}
	if slices.Contains(narrowed, profile.CapabilityCommentAdd) || !slices.Contains(original.Capabilities, profile.CapabilityCommentAdd) {
		t.Fatalf("fixture must start with comment-add: %v", original.Capabilities)
	}
	if _, err := f.service.SetProfileCapabilities(t.Context(), "work", narrowed, true); err != nil {
		t.Fatal(err)
	}
	_, err = reconcile()
	requireCapabilityError(t, err, "OPERATOR_CAPABILITY_REQUIRED", errx.CodePermission)
	if credentials.calls != 0 || network.calls != 0 {
		t.Fatalf("narrowed reconcile touched credentials=%d network=%d", credentials.calls, network.calls)
	}
	if record, err := f.service.OperatorWrites.Get(t.Context(), p.PlanID); err != nil || record.State != operatorwrite.StateUnknown {
		t.Fatalf("narrowed reconcile changed the record: %#v %v", record, err)
	}

	if _, err := f.service.SetProfileCapabilities(t.Context(), "work", original.Capabilities, true); err != nil {
		t.Fatal(err)
	}
	counting := &loadCountingCredentials{CredentialAccessStore: realCredentials}
	f.service.Credentials, f.service.HTTP = counting, realHTTP
	result, err := reconcile()
	if err != nil || result.State != "reconciled" {
		t.Fatalf("reconcile after restoring the list: %#v %v", result, err)
	}
	if counting.loads == 0 || f.exactComments.Load() != 1 || f.posts.Load() != 0 {
		t.Fatalf("loads=%d exact reads=%d posts=%d, want the reconcile to pass the binding and read once", counting.loads, f.exactComments.Load(), f.posts.Load())
	}
	policyAfter, err := f.service.Policies.Get(t.Context(), "work")
	if err != nil || !reflect.DeepEqual(policyAfter, policyBefore) {
		t.Fatalf("policy before %#v after %#v err=%v, want the revision untouched throughout", policyBefore, policyAfter, err)
	}
}
