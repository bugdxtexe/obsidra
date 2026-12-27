package server

import (
	"strings"
	"testing"
)

func TestParseGraphQLIntrospectionSummarizesOperations(t *testing.T) {
	body := `{"data":{"__schema":{"queryType":{"name":"Query"},"mutationType":{"name":"Mutation"},"types":[{"name":"Query","kind":"OBJECT","fields":[{"name":"viewer","args":[]},{"name":"user","args":[{"name":"id"}]}]},{"name":"Mutation","kind":"OBJECT","fields":[{"name":"updateProfile","args":[{"name":"input"}]}]},{"name":"ProfileInput","kind":"INPUT_OBJECT","inputFields":[{"name":"bio"}]}]}}}`
	schema, err := parseGraphQLIntrospection(body)
	if err != nil {
		t.Fatal(err)
	}
	if schema["query_type"] != "Query" || schema["mutation_type"] != "Mutation" {
		t.Fatalf("schema roots = %+v", schema)
	}
	ops, _ := schema["operations"].([]map[string]any)
	if len(ops) != 3 {
		t.Fatalf("operations = %+v", ops)
	}
	inputTypes, _ := schema["input_types"].([]string)
	if len(inputTypes) != 1 || inputTypes[0] != "ProfileInput" {
		t.Fatalf("input types = %v", inputTypes)
	}
}

func TestRawWorkbenchBodyUnwrapsFenceAndSummarize(t *testing.T) {
	wrapped := "<UNTRUSTED_TARGET_DATA source=\"http_request\" risk=\"low\">\n{\"data\":null,\"errors\":[{\"message\":\"denied\"}]}\n</UNTRUSTED_TARGET_DATA>"
	raw := rawWorkbenchBody(map[string]any{"body": wrapped})
	if !strings.HasPrefix(raw, `{"data"`) {
		t.Fatalf("raw body = %q", raw)
	}
	summary := summarizeGraphQLResponse(map[string]any{"body": wrapped, "req_id": "hr-1", "status": 200})
	if summary["req_id"] != "hr-1" || summary["error_count"] != 1 || summary["has_data"] != false {
		t.Fatalf("summary = %+v", summary)
	}
}
