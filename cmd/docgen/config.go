package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"

	"github.com/iamlakshya/simstim/internal/brand"
	"github.com/iamlakshya/simstim/internal/client"
)

// field is one key of a config file, read from a struct's source.
type field struct {
	key, typ, doc, def string
}

// configPage documents config.toml and hosts.toml from the comments on the
// Settings, Host, Provider and Machine structs in internal/client.
func configPage(repo string) ([]byte, error) {
	clientDir := filepath.Join(repo, "internal", "client")
	entries, err := os.ReadDir(clientDir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", clientDir, err)
	}
	fset := token.NewFileSet()
	types := map[string]*ast.StructType{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(clientDir, name), nil, parser.ParseComments)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			if ts, ok := n.(*ast.TypeSpec); ok {
				if st, ok := ts.Type.(*ast.StructType); ok {
					types[ts.Name.Name] = st
				}
			}
			return true
		})
	}
	for _, want := range []string{"Settings", "hostsFile", "Host", "Provider", "Machine"} {
		if types[want] == nil {
			return nil, fmt.Errorf("no struct %s in internal/client", want)
		}
	}
	defaults := flatten(reflect.ValueOf(client.DefaultSettings()), "")
	settings := fields(types["Settings"], "", types, defaults)
	hosts := append(topHostFields(types["hostsFile"]), fields(types["Host"], "", types, nil)...)

	var b strings.Builder
	b.WriteString(header("Configuration", "2"))
	fmt.Fprintf(&b, "%s reads two strict TOML files from `~/.config/%s/` (or `$XDG_CONFIG_HOME/%s/`). `%s config path` prints where they are, and `%s config check` validates both files with line and column numbers for unknown keys or wrong types. Command-line flags override per-host, profile and repository settings, which override top-level defaults in `config.toml`; a weaker `sandbox.wall` setting never lowers a host's `wall_floor` without `--downgrade`.\n\n", brand.DisplayName, brand.Name, brand.Name, brand.Name, brand.Name)
	b.WriteString("## config.toml\n\nYour global defaults: `[sandbox]`, `[network]`, `[classifier]`, `[profiles]`, `[repos]`, `[secrets]`, `[images]`, `[placement]`, `[machines]`, `[attach]`, `[agents]`, `[sessions]`, `[ui]`, `[keymap]` and `[[hooks]]`. Every key is optional; a missing key takes its default. `[secrets]` stores commands that print values at session start, never secret values themselves ([pass secrets](../how-to/secrets.md)), and `[[hooks]]` runs laptop-side commands on client events ([laptop hooks and plugins](../how-to/hooks-and-plugins.md)).\n\n")
	table(&b, settings, true)
	fmt.Fprintf(&b, "\n## hosts.toml\n\nThe hosts you added, plus an optional top-level `default` host name or `\"auto\"` (set with `%s host default <host>` or `%s host default auto`, cleared with `%s host default --clear`, and overridden by `%s`). `host add` (including `host add --local` on Apple silicon Macs) and `host create` write entries, `host set` updates fields safely, and you can edit the file by hand. Each host is a `[[host]]` table.\n\n", brand.Name, brand.Name, brand.Name, brand.Env("DEFAULT_HOST"))
	table(&b, hosts, false)
	return []byte(b.String()), nil
}

func topHostFields(st *ast.StructType) []field {
	var out []field
	for _, f := range st.Fields.List {
		key := tomlKey(f)
		if key == "" || key == "-" || key == "host" {
			continue
		}
		out = append(out, field{key: key, typ: typeName(f.Type), doc: plainDoc(f)})
	}
	return out
}

// fields lists a struct's keys, depth first, with nested tables as
// "section.key". Map fields are listed as tables of their own.
func fields(st *ast.StructType, prefix string, types map[string]*ast.StructType, defaults map[string]string) []field {
	var out []field
	for _, f := range st.Fields.List {
		key := tomlKey(f)
		if key == "" || key == "-" {
			continue
		}
		full := key
		if prefix != "" {
			full = prefix + "." + key
		}
		doc := plainDoc(f)
		switch t := f.Type.(type) {
		case *ast.StructType:
			out = append(out, fields(t, full, types, defaults)...)
			continue
		case *ast.Ident:
			if types[t.Name] != nil {
				out = append(out, fields(types[t.Name], full, types, defaults)...)
				continue
			}
		case *ast.StarExpr:
			if id, ok := t.X.(*ast.Ident); ok && types[id.Name] != nil {
				out = append(out, field{key: "[" + full + "]", typ: "table", doc: doc})
				out = append(out, fields(types[id.Name], full, types, defaults)...)
				continue
			}
		case *ast.ArrayType:
			if id, ok := t.Elt.(*ast.Ident); ok && types[id.Name] != nil {
				out = append(out, field{key: "[[" + full + "]]", typ: "array of tables", doc: doc})
				out = append(out, fields(types[id.Name], full, types, defaults)...)
				continue
			}
		}
		out = append(out, field{key: full, typ: typeName(f.Type), doc: doc, def: defaults[full]})
	}
	return out
}

func tomlKey(f *ast.Field) string {
	if f.Tag == nil {
		return ""
	}
	tag := reflect.StructTag(strings.Trim(f.Tag.Value, "`")).Get("toml")
	return strings.Split(tag, ",")[0]
}

func typeName(e ast.Expr) string {
	switch t := e.(type) {
	case *ast.StarExpr:
		return typeName(t.X)
	case *ast.Ident:
		switch t.Name {
		case "string":
			return "string"
		case "bool":
			return "boolean"
		case "int", "int64":
			return "integer"
		case "any":
			return "string or array of string"
		}
		return t.Name
	case *ast.SelectorExpr:
		if id, ok := t.X.(*ast.Ident); ok && id.Name == "time" && t.Sel.Name == "Time" {
			return "RFC 3339 time"
		}
		return "value"
	case *ast.MapType:
		return "table"
	case *ast.ArrayType:
		return "array of " + typeName(t.Elt)
	}
	return "value"
}

// flatten turns a settings value into "section.key" = default.
func flatten(v reflect.Value, prefix string) map[string]string {
	out := map[string]string{}
	t := v.Type()
	for i := range t.NumField() {
		key := strings.Split(t.Field(i).Tag.Get("toml"), ",")[0]
		if key == "" {
			continue
		}
		if prefix != "" {
			key = prefix + "." + key
		}
		fv := v.Field(i)
		switch fv.Kind() {
		case reflect.Struct:
			for k, d := range flatten(fv, key) {
				out[k] = d
			}
		case reflect.String:
			if fv.String() != "" {
				out[key] = "`" + quote(fv.String()) + "`"
			}
		case reflect.Bool:
			out[key] = fmt.Sprintf("`%v`", fv.Bool())
		case reflect.Pointer:
			if !fv.IsNil() {
				elem := fv.Elem()
				switch elem.Kind() {
				case reflect.Bool:
					out[key] = fmt.Sprintf("`%v`", elem.Bool())
				case reflect.String:
					if elem.String() != "" {
						out[key] = "`" + quote(elem.String()) + "`"
					}
				case reflect.Int, reflect.Int64:
					out[key] = fmt.Sprintf("`%d`", elem.Int())
				default:
					// Other pointer targets have no default worth showing.
				}
			}
		default:
			// Other kinds have no default worth showing.
		}
	}
	return out
}

func table(b *strings.Builder, fs []field, withDefault bool) {
	if withDefault {
		b.WriteString("| Key | Type | Default | What it does |\n| --- | --- | --- | --- |\n")
	} else {
		b.WriteString("| Key | Type | What it does |\n| --- | --- | --- |\n")
	}
	for _, f := range fs {
		def := f.def
		if def == "" {
			def = "—"
		}
		doc := strings.ReplaceAll(f.doc, "|", "\\|")
		if withDefault {
			fmt.Fprintf(b, "| `%s` | %s | %s | %s |\n", f.key, f.typ, def, doc)
		} else {
			fmt.Fprintf(b, "| `%s` | %s | %s |\n", f.key, f.typ, doc)
		}
	}
}

// plainDoc is a field's comment as a sentence for users: Go's "Motion turns
// the animation on" becomes "Turns the animation on".
func plainDoc(f *ast.Field) string {
	words := strings.Fields(f.Doc.Text())
	if len(words) > 1 && len(f.Names) == 1 && words[0] == f.Names[0].Name {
		words = words[1:]
		if r := []rune(words[0]); len(r) > 0 {
			words[0] = strings.ToUpper(string(r[0])) + string(r[1:])
		}
	}
	return strings.Join(words, " ")
}
