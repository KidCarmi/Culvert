package surface

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
)

// normalizer renders Go syntax as a canonical, formatting- and
// comment-insensitive string. Binary expressions are fully parenthesised and
// parentheses in the source are dropped, so the rendering is the expression's
// structure, not its layout. ident, when set, renders each identifier (the
// fingerprint renames locals and resolves constants through it); call, lit
// and fn, when set, may render a call, a composite literal or a function
// literal themselves (the statement trace drops message and phase-parameter
// arguments, splits phase lists and fingerprints function literal bodies as
// statements of their own).
type normalizer struct {
	ident func(*ast.Ident) string
	call  func(*ast.CallExpr) (string, bool)
	lit   func(*ast.CompositeLit) (string, bool)
	fn    func(*ast.FuncLit) (string, bool)
}

func (n *normalizer) id(x *ast.Ident) string {
	if n.ident != nil {
		return n.ident(x)
	}
	return x.Name
}

func (n *normalizer) list(es []ast.Expr) string {
	parts := make([]string, 0, len(es))
	for _, e := range es {
		parts = append(parts, n.expr(e))
	}
	return strings.Join(parts, ", ")
}

// expr renders an expression.
func (n *normalizer) expr(e ast.Expr) string {
	switch x := e.(type) {
	case nil:
		return ""
	case *ast.Ident:
		return n.id(x)
	case *ast.BasicLit:
		return x.Value
	case *ast.SelectorExpr:
		return n.expr(x.X) + "." + x.Sel.Name
	case *ast.StarExpr:
		return "*" + n.expr(x.X)
	case *ast.UnaryExpr:
		return x.Op.String() + n.expr(x.X)
	case *ast.BinaryExpr:
		return "(" + n.expr(x.X) + " " + x.Op.String() + " " + n.expr(x.Y) + ")"
	case *ast.ParenExpr:
		return n.expr(x.X)
	case *ast.KeyValueExpr:
		return n.expr(x.Key) + ": " + n.expr(x.Value)
	}
	if s, ok := n.compound(e); ok {
		return s
	}
	return n.typeExpr(e)
}

// compound renders calls, index and slice expressions, literals and type
// assertions.
func (n *normalizer) compound(e ast.Expr) (string, bool) {
	if s, ok := n.hook(e); ok {
		return s, true
	}
	switch x := e.(type) {
	case *ast.CallExpr:
		dots := ""
		if x.Ellipsis.IsValid() {
			dots = "..."
		}
		return n.expr(x.Fun) + "(" + n.list(x.Args) + dots + ")", true
	case *ast.IndexExpr:
		return n.expr(x.X) + "[" + n.expr(x.Index) + "]", true
	case *ast.IndexListExpr:
		return n.expr(x.X) + "[" + n.list(x.Indices) + "]", true
	case *ast.SliceExpr:
		s := n.expr(x.X) + "[" + n.expr(x.Low) + ":" + n.expr(x.High)
		if x.Slice3 {
			s += ":" + n.expr(x.Max)
		}
		return s + "]", true
	case *ast.CompositeLit:
		return n.expr(x.Type) + "{" + n.list(x.Elts) + "}", true
	case *ast.TypeAssertExpr:
		if x.Type == nil {
			return n.expr(x.X) + ".(type)", true
		}
		return n.expr(x.X) + ".(" + n.expr(x.Type) + ")", true
	case *ast.FuncLit:
		// Its statements are fingerprinted as their own sites and edges
		// (with a function-literal guard), not through the enclosing
		// expression.
		return "func" + n.fieldTypes(x.Type.Params) + "{…}", true
	}
	return "", false
}

// hook lets a set call, lit or fn hook render its node.
func (n *normalizer) hook(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.CallExpr:
		if n.call != nil {
			return n.call(x)
		}
	case *ast.CompositeLit:
		if n.lit != nil {
			return n.lit(x)
		}
	case *ast.FuncLit:
		if n.fn != nil {
			return n.fn(x)
		}
	}
	return "", false
}

// typeExpr renders type expressions.
func (n *normalizer) typeExpr(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.ArrayType:
		return "[" + n.expr(x.Len) + "]" + n.expr(x.Elt)
	case *ast.MapType:
		return "map[" + n.expr(x.Key) + "]" + n.expr(x.Value)
	case *ast.ChanType:
		return "chan " + n.expr(x.Value)
	case *ast.Ellipsis:
		return "..." + n.expr(x.Elt)
	case *ast.FuncType:
		return "func" + n.fieldTypes(x.Params) + n.fieldTypes(x.Results)
	case *ast.InterfaceType:
		return "interface" + n.fieldTypes(x.Methods)
	case *ast.StructType:
		return "struct" + n.fieldTypes(x.Fields)
	}
	return fmt.Sprintf("<%T>", e)
}

func (n *normalizer) fieldTypes(fl *ast.FieldList) string {
	if fl == nil {
		return "()"
	}
	var parts []string
	for _, f := range fl.List {
		k := max(1, len(f.Names))
		for range k {
			parts = append(parts, n.expr(f.Type))
		}
	}
	return "(" + strings.Join(parts, ", ") + ")"
}

// stmt renders a simple statement (an if or switch init, a for post).
func (n *normalizer) stmt(s ast.Stmt) string {
	switch x := s.(type) {
	case nil:
		return ""
	case *ast.AssignStmt:
		return n.list(x.Lhs) + " " + x.Tok.String() + " " + n.list(x.Rhs)
	case *ast.IncDecStmt:
		return n.expr(x.X) + x.Tok.String()
	case *ast.ExprStmt:
		return n.expr(x.X)
	case *ast.SendStmt:
		return n.expr(x.Chan) + " <- " + n.expr(x.Value)
	case *ast.ReturnStmt:
		return "return " + n.list(x.Results)
	case *ast.BranchStmt:
		if x.Label != nil {
			return x.Tok.String() + " " + x.Label.Name
		}
		return x.Tok.String()
	case *ast.DeclStmt:
		return "declaration"
	}
	return fmt.Sprintf("<%T>", s)
}

// zeroValue reports whether e is the literal zero value "", 0, false or nil.
func zeroValue(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Value == `""` || x.Value == "``" || (x.Kind == token.INT && x.Value == "0")
	case *ast.Ident:
		return x.Name == "nil" || x.Name == "false"
	}
	return false
}
