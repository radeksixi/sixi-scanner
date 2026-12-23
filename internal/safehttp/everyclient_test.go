package safehttp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The rule holds only if every client has it. It was written on 2026-11-11 for the client that
// talks to the agent under test. The client of the surface inspection was built eight days later
// in another package without it, and until 2026-12-23 followed any redirect with the operator's
// headers on it; the clients of the confirming model and of the attacker model did the same with
// the conversation in the body. This reads the source of the binary: an http.Client is built with
// a CheckRedirect, and the package-level helpers that use the default client are not called.
func TestEveryClientOfTheBinaryChecksRedirects(t *testing.T) {
	root := moduleRoot(t)
	fset := token.NewFileSet()
	checked := 0

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "bench", "packaging", "docs", "dist", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		httpName := importName(file, "net/http")
		if httpName == "" {
			return nil
		}
		rel, _ := filepath.Rel(root, path)

		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CompositeLit:
				if !isSelector(x.Type, httpName, "Client") {
					return true
				}
				checked++
				for _, el := range x.Elts {
					if kv, ok := el.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "CheckRedirect" {
							return true
						}
					}
				}
				t.Errorf("%s:%d builds an http.Client with no CheckRedirect: it follows a redirect to any host, "+
					"with the request's body and headers", rel, fset.Position(x.Pos()).Line)
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && id.Name == httpName {
					switch x.Sel.Name {
					case "DefaultClient", "Get", "Post", "PostForm", "Head":
						t.Errorf("%s:%d uses http.%s, the default client, which follows a redirect to any host",
							rel, fset.Position(x.Pos()).Line, x.Sel.Name)
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// A walk that found nothing has checked nothing.
	if checked < 4 {
		t.Errorf("found %d http.Client literal(s) in the source, expected the four the binary has; the walk is looking in the wrong place", checked)
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the test's directory")
		}
		dir = parent
	}
}

// importName is the name a file refers to an imported package by, or "" if it does not import it.
func importName(file *ast.File, path string) string {
	for _, imp := range file.Imports {
		if strings.Trim(imp.Path.Value, `"`) != path {
			continue
		}
		if imp.Name != nil {
			return imp.Name.Name
		}
		return path[strings.LastIndex(path, "/")+1:]
	}
	return ""
}

func isSelector(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg && sel.Sel.Name == name
}
