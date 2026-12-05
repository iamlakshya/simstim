package egress

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

type graphqlRule struct {
	mutation string
	mode     string // "deny", "visibility", "session_branch", "session_ref", "session_refs"
	reason   string
	source   string
}

type graphqlPayload struct {
	Query         string         `json:"query"`
	Variables     map[string]any `json:"variables"`
	OperationName string         `json:"operationName"`
}

const (
	maxGraphQLSelections = 10_000
	maxGraphQLDepth      = 128

	fragUnvisited uint8 = 0
	fragVisiting  uint8 = 1
	fragVerified  uint8 = 2
)

type graphqlWalkState struct {
	frags        map[string]*ast.FragmentDefinition
	fragState    map[string]uint8
	selections   int
	vars         map[string]any
	rules        map[string]graphqlRule
	branchPrefix string
	refPrefix    string
}

// checkGitHubGraphQL parses a GitHub GraphQL HTTP JSON body using
// vektah/gqlparser/v2 and refuses restricted mutations, visibility edits,
// workflow file edits and ref writes outside the session's branch prefix
// (isolation spec 7.2). Any unparseable JSON or GraphQL body fails closed.
func checkGitHubGraphQL(body []byte, rules map[string]graphqlRule, branchPrefix, refPrefix string) error {
	if len(bytes.TrimSpace(body)) == 0 {
		return errors.New("empty GraphQL request body is refused")
	}
	var payload graphqlPayload
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&payload); err != nil {
		return fmt.Errorf("invalid GraphQL JSON body: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing data in GraphQL JSON body is refused")
	}
	if strings.TrimSpace(payload.Query) == "" {
		return errors.New("GraphQL request missing query string is refused")
	}
	doc, perr := parser.ParseQuery(&ast.Source{Input: payload.Query})
	if perr != nil {
		return fmt.Errorf("unparseable GraphQL document is refused: %w", perr)
	}

	frags := make(map[string]*ast.FragmentDefinition, len(doc.Fragments))
	for _, f := range doc.Fragments {
		if _, dup := frags[f.Name]; dup {
			return fmt.Errorf("duplicate GraphQL fragment %q is refused", f.Name)
		}
		frags[f.Name] = f
	}
	walk := &graphqlWalkState{
		frags:        frags,
		fragState:    make(map[string]uint8, len(frags)),
		rules:        rules,
		branchPrefix: branchPrefix,
		refPrefix:    refPrefix,
	}
	for _, op := range doc.Operations {
		if op.Operation != ast.Mutation {
			continue
		}
		opVars, verr := effectiveGraphQLVars(op, payload.Variables)
		if verr != nil {
			return verr
		}
		walk.vars = opVars
		clear(walk.fragState)
		if err := walk.checkSelections(op.SelectionSet, 0); err != nil {
			return err
		}
	}
	return nil
}

func effectiveGraphQLVars(op *ast.OperationDefinition, supplied map[string]any) (map[string]any, error) {
	if len(op.VariableDefinitions) == 0 {
		return supplied, nil
	}
	out := make(map[string]any, len(supplied)+len(op.VariableDefinitions))
	for k, v := range supplied {
		out[k] = v
	}
	for _, vd := range op.VariableDefinitions {
		if vd == nil || vd.DefaultValue == nil {
			continue
		}
		if _, present := out[vd.Variable]; present {
			continue
		}
		if !allGraphQLVarsDefined(vd.DefaultValue, nil) {
			return nil, fmt.Errorf("GraphQL variable $%s default value contains variable reference", vd.Variable)
		}
		defVal, err := vd.DefaultValue.Value(nil)
		if err != nil {
			return nil, fmt.Errorf("invalid GraphQL default value for $%s: %w", vd.Variable, err)
		}
		out[vd.Variable] = defVal
	}
	return out, nil
}

func (w *graphqlWalkState) checkSelections(set ast.SelectionSet, depth int) error {
	if depth > maxGraphQLDepth {
		return errors.New("GraphQL mutation exceeds maximum fragment depth")
	}
	for _, sel := range set {
		w.selections++
		if w.selections > maxGraphQLSelections {
			return errors.New("GraphQL mutation exceeds maximum selection count")
		}
		switch s := sel.(type) {
		case *ast.Field:
			if err := checkGraphQLMutationField(s, w.vars, w.rules, w.branchPrefix, w.refPrefix); err != nil {
				return err
			}
		case *ast.InlineFragment:
			if err := w.checkSelections(s.SelectionSet, depth+1); err != nil {
				return err
			}
		case *ast.FragmentSpread:
			if err := w.checkFragmentSpread(s.Name, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func (w *graphqlWalkState) checkFragmentSpread(name string, depth int) error {
	frag, ok := w.frags[name]
	if !ok {
		return fmt.Errorf("unknown GraphQL fragment %q in mutation is refused", name)
	}
	switch w.fragState[name] {
	case fragVisiting:
		return fmt.Errorf("cyclic GraphQL fragment %q in mutation is refused", name)
	case fragVerified:
		return nil
	}
	w.fragState[name] = fragVisiting
	if err := w.checkSelections(frag.SelectionSet, depth); err != nil {
		return err
	}
	w.fragState[name] = fragVerified
	return nil
}

func checkGraphQLMutationField(
	field *ast.Field,
	vars map[string]any,
	rules map[string]graphqlRule,
	branchPrefix, refPrefix string,
) error {
	r, restricted := rules[field.Name]
	if !restricted {
		return nil
	}
	switch r.mode {
	case "deny":
		return fmt.Errorf("GraphQL mutation %s: %s", field.Name, r.reason)
	case "visibility":
		input, ok := resolveMutationInput(field, vars)
		if !ok {
			return fmt.Errorf("GraphQL mutation %s: cannot inspect input (%s)", field.Name, r.reason)
		}
		for _, forbidden := range []string{"visibility", "private", "defaultBranch", "defaultBranchRef"} {
			if _, has := input[forbidden]; has {
				return fmt.Errorf("GraphQL mutation %s sets %s: %s", field.Name, forbidden, r.reason)
			}
		}
		return nil
	case "session_branch":
		return checkGraphQLCommitOnBranch(field, vars, r, branchPrefix)
	case "session_ref":
		if field.Name == "deleteRef" {
			return fmt.Errorf("GraphQL mutation %s: %s", field.Name, r.reason)
		}
		input, ok := resolveMutationInput(field, vars)
		if !ok {
			return fmt.Errorf("GraphQL mutation %s: cannot verify ref name (%s)", field.Name, r.reason)
		}
		name, _ := input["name"].(string)
		if !IsAllowedSessionRef(name, refPrefix) {
			return fmt.Errorf("GraphQL mutation %s targets ref %q outside %s: %s", field.Name, name, refPrefix, r.reason)
		}
		return nil
	case "session_refs":
		return checkGraphQLUpdateRefs(field, vars, r, refPrefix)
	default:
		return fmt.Errorf("GraphQL mutation %s: %s", field.Name, r.reason)
	}
}

func checkGraphQLCommitOnBranch(field *ast.Field, vars map[string]any, r graphqlRule, branchPrefix string) error {
	input, ok := resolveMutationInput(field, vars)
	if !ok {
		return fmt.Errorf("GraphQL mutation %s: cannot verify target branch (%s)", field.Name, r.reason)
	}
	branchObj, ok := input["branch"].(map[string]any)
	if !ok {
		return fmt.Errorf("GraphQL mutation %s: missing input.branch (%s)", field.Name, r.reason)
	}
	branchName, _ := branchObj["branchName"].(string)
	if !IsAllowedSessionBranch(branchName, branchPrefix) {
		return fmt.Errorf("GraphQL mutation %s targets branch %q outside %s: %s", field.Name, branchName, branchPrefix, r.reason)
	}
	if fcRaw, hasFC := input["fileChanges"]; hasFC && fcRaw != nil {
		fc, ok := fcRaw.(map[string]any)
		if !ok {
			return fmt.Errorf("GraphQL mutation %s: invalid fileChanges", field.Name)
		}
		for _, listKey := range []string{"additions", "deletions"} {
			rawList, has := fc[listKey]
			if !has || rawList == nil {
				continue
			}
			items, ok := rawList.([]any)
			if !ok {
				return fmt.Errorf("GraphQL mutation %s: invalid fileChanges.%s", field.Name, listKey)
			}
			for _, item := range items {
				obj, ok := item.(map[string]any)
				if !ok {
					return fmt.Errorf("GraphQL mutation %s: invalid file change entry", field.Name)
				}
				p, _ := obj["path"].(string)
				if touchesGitHubWorkflowPath(p) {
					return fmt.Errorf("GraphQL mutation %s touches %q: changing .github files or workflows is not allowed", field.Name, p)
				}
			}
		}
	}
	return nil
}

func checkGraphQLUpdateRefs(field *ast.Field, vars map[string]any, r graphqlRule, refPrefix string) error {
	input, ok := resolveMutationInput(field, vars)
	if !ok {
		return fmt.Errorf("GraphQL mutation %s: cannot verify refUpdates (%s)", field.Name, r.reason)
	}
	rawList, ok := input["refUpdates"].([]any)
	if !ok || len(rawList) == 0 {
		return fmt.Errorf("GraphQL mutation %s: missing refUpdates (%s)", field.Name, r.reason)
	}
	for _, item := range rawList {
		obj, ok := item.(map[string]any)
		if !ok {
			return fmt.Errorf("GraphQL mutation %s: invalid refUpdates entry", field.Name)
		}
		name, _ := obj["name"].(string)
		if !IsAllowedSessionRef(name, refPrefix) {
			return fmt.Errorf("GraphQL mutation %s targets ref %q outside %s: %s", field.Name, name, refPrefix, r.reason)
		}
		if afterOID, ok := obj["afterOid"].(string); ok && isZeroOID(afterOID) {
			return fmt.Errorf("GraphQL mutation %s attempts to delete ref %q: deleting refs is not allowed", field.Name, name)
		}
	}
	return nil
}

func touchesGitHubWorkflowPath(p string) bool {
	cleaned := strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(p, "\\", "/")), "/")
	return cleaned == ".github" || strings.HasPrefix(cleaned, ".github/")
}

func resolveMutationInput(field *ast.Field, vars map[string]any) (map[string]any, bool) {
	if field == nil {
		return nil, false
	}
	arg := field.Arguments.ForName("input")
	if arg == nil || arg.Value == nil {
		return nil, false
	}
	if !allGraphQLVarsDefined(arg.Value, vars) {
		return nil, false
	}
	val, err := arg.Value.Value(vars)
	if err != nil {
		return nil, false
	}
	obj, ok := val.(map[string]any)
	return obj, ok
}

// allGraphQLVarsDefined verifies that every ast.Variable node inside val is
// present in vars so gqlparser's Value(vars) (which maps undefined variables
// without VariableDefinition to nil) cannot weaken fail-closed checks.
func allGraphQLVarsDefined(val *ast.Value, vars map[string]any) bool {
	if val == nil {
		return false
	}
	switch val.Kind {
	case ast.Variable:
		if vars == nil {
			return false
		}
		_, ok := vars[val.Raw]
		return ok
	case ast.ListValue, ast.ObjectValue:
		for _, ch := range val.Children {
			if !allGraphQLVarsDefined(ch.Value, vars) {
				return false
			}
		}
		return true
	default:
		return true
	}
}
