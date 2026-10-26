package graphqlscan

import (
	"strings"
	"testing"
)

func TestScanScriptForOperations_FindsQueryAndMutation(t *testing.T) {
	content := `
	const GET_USER = gql` + "`" + `
		query GetUser($id: ID!) {
			user(id: $id) { name }
		}
	` + "`" + `;
	const UPDATE_PROFILE = gql` + "`" + `
		mutation UpdateProfile($input: ProfileInput!) {
			updateProfile(input: $input) { id }
		}
	` + "`" + `;
	`
	ops := ScanScriptForOperations(content)
	if len(ops) != 2 {
		t.Fatalf("expected 2 operations, got %d: %v", len(ops), ops)
	}
	joined := strings.Join(ops, "|")
	if !strings.Contains(joined, "query GetUser") || !strings.Contains(joined, "mutation UpdateProfile") {
		t.Errorf("expected GetUser query and UpdateProfile mutation, got %v", ops)
	}
}

func TestScanScriptForOperations_NoOperationsFound(t *testing.T) {
	ops := ScanScriptForOperations(`function add(a, b) { return a + b; }`)
	if ops != nil {
		t.Errorf("expected nil for content with no GraphQL operations, got %v", ops)
	}
}

func TestFindingForExposedOperations_EmptyReturnsNothing(t *testing.T) {
	f := FindingForExposedOperations("http://example.com/app.js", nil)
	if f.Title != "" {
		t.Errorf("expected no finding for an empty operations list, got %+v", f)
	}
}

func TestFindingForExposedOperations_ReportsOperations(t *testing.T) {
	f := FindingForExposedOperations("http://example.com/app.js", []string{"query GetUser", "mutation UpdateProfile"})
	if f.Title == "" {
		t.Fatal("expected a finding")
	}
	if !strings.Contains(f.Evidence, "GetUser") {
		t.Errorf("expected operation names in evidence, got %q", f.Evidence)
	}
}
