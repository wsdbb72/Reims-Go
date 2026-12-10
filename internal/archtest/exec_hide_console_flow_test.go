package archtest

import (
	"fmt"
	"go/ast"
	"go/token"
)

type cmdState struct {
	pos            token.Pos
	varName        string
	arg0           string
	callIdx        int
	hideWindow     bool
	createNoWindow bool
	reported       bool
}

func (c *cmdState) isHidden() bool {
	return c.hideWindow || c.createNoWindow
}

type hideFlags struct {
	hw  bool
	cnw bool
}

type loopControl struct {
	label          string
	breakSnapshots []map[*cmdState]hideFlags
	contSnapshots  []map[*cmdState]hideFlags
}

func snapshotCmdFlags(active map[*lexObj]*cmdState) map[*cmdState]hideFlags {
	snap := make(map[*cmdState]hideFlags, len(active))
	for _, st := range active {
		if st != nil {
			snap[st] = hideFlags{hw: st.hideWindow, cnw: st.createNoWindow}
		}
	}
	return snap
}

func restoreCmdFlags(snap map[*cmdState]hideFlags) {
	for st, f := range snap {
		st.hideWindow = f.hw
		st.createNoWindow = f.cnw
	}
}

func intersectFlags(a, b hideFlags) hideFlags {
	return hideFlags{hw: a.hw && b.hw, cnw: a.cnw && b.cnw}
}

func isExecLaunchMethod(name string) bool {
	switch name {
	case "Run", "Start", "Output", "CombinedOutput":
		return true
	}
	return false
}

func execCommandArg0(fset *token.FileSet, call *ast.CallExpr) string {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	idx := 0
	if sel.Sel.Name == "CommandContext" {
		idx = 1
	}
	if idx < len(call.Args) {
		return renderExprShort(fset, call.Args[idx])
	}
	return ""
}

func analyzeFileExecHideConsole(
	fset *token.FileSet,
	relPath string,
	pkgDir string,
	file *ast.File,
	pkgUintConsts map[string]uint64,
	allowlist map[string]execAllowEntry,
	seenAllow map[string]int,
) []string {
	execAlias := findStdImportAlias(file, "os/exec")
	if execAlias == "" {
		return nil
	}
	winAlias := findImportAlias(file, "golang.org/x/sys/windows")
	hostAlias := findImportAlias(file, "github.com/Nwflower/reims-go/internal/host")
	executilAlias := findImportAlias(file, "github.com/Nwflower/reims-go/internal/executil")

	var issues []string

	isExecCommandCall := func(expr ast.Expr, scope *lexScope) (*ast.CallExpr, bool) {
		call, ok := expr.(*ast.CallExpr)
		if !ok {
			return nil, false
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return nil, false
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || scope.lookup(id.Name) != nil || id.Name != execAlias {
			return nil, false
		}
		return call, sel.Sel.Name == "Command" || sel.Sel.Name == "CommandContext"
	}

	isHideConsoleCall := func(call *ast.CallExpr, scope *lexScope) (*ast.Ident, bool) {
		if len(call.Args) != 1 {
			return nil, false
		}
		arg, ok := call.Args[0].(*ast.Ident)
		if !ok {
			return nil, false
		}
		switch fn := call.Fun.(type) {
		case *ast.SelectorExpr:
			id, ok := fn.X.(*ast.Ident)
			if !ok || fn.Sel.Name != "HideConsole" || scope.lookup(id.Name) != nil {
				return nil, false
			}
			if (hostAlias != "" && id.Name == hostAlias) || (executilAlias != "" && id.Name == executilAlias) {
				return arg, true
			}
		case *ast.Ident:
			if pkgDir == "internal/host" && fn.Name == "HideConsole" && scope.lookup("HideConsole") == nil {
				return arg, true
			}
		}
		return nil, false
	}

	checkOwner := func(ownerName string, root ast.Node, fnType *ast.FuncType, recv *ast.FieldList) {
		callSeq := 0

		reportOrAllow := func(st *cmdState, direct bool, atPos token.Pos, reason string) {
			if st.reported || st.isHidden() {
				return
			}
			st.reported = true
			key := fmt.Sprintf("%s:%s#%d", relPath, ownerName, st.callIdx)
			if entry, ok := allowlist[key]; ok {
				seenAllow[key]++
				if entry.arg0 != "" && st.arg0 != entry.arg0 {
					pos := fset.Position(st.pos)
					issues = append(issues, fmt.Sprintf("%s:%d (%s): allowlist entry %s expects arg0=%q, got %q (callsite shifted?)", relPath, pos.Line, ownerName, key, entry.arg0, st.arg0))
				}
				return
			}
			pos := fset.Position(atPos)
			if direct {
				issues = append(issues, fmt.Sprintf("%s:%d (%s #%d): direct %s.Command* call without hiding console; use executil.CommandHidden/RunHidden or host.HideConsole", relPath, pos.Line, ownerName, st.callIdx, execAlias))
			} else {
				issues = append(issues, fmt.Sprintf("%s:%d (%s #%d): Windows subprocess %q (%s) must be hidden via host.HideConsole / executil.CommandHidden / verified SysProcAttr before launch", relPath, pos.Line, ownerName, st.callIdx, st.varName, reason))
			}
		}

		var walkStmts func(stmts []ast.Stmt, scope *lexScope, active map[*lexObj]*cmdState, loops []*loopControl) (terminated bool)
		var walkExpr func(expr ast.Expr, scope *lexScope, active map[*lexObj]*cmdState, allowSyncHide bool)

		cloneActive := func(in map[*lexObj]*cmdState) map[*lexObj]*cmdState {
			out := make(map[*lexObj]*cmdState, len(in))
			for k, v := range in {
				out[k] = v
			}
			return out
		}

		walkClosure := func(lit *ast.FuncLit, parentScope *lexScope, parentActive map[*lexObj]*cmdState) {
			litScope := newLexScope(parentScope)
			litScope.defineFieldList(lit.Type.Params)
			litScope.defineFieldList(lit.Type.Results)
			before := snapshotCmdFlags(parentActive)
			walkStmts(lit.Body.List, litScope, cloneActive(parentActive), nil)
			after := snapshotCmdFlags(parentActive)
			// Closure body may run asynchronously or not before outer launch:
			// never let it mark an outer cmd hidden, but DO propagate revocations.
			for st, bf := range before {
				af := after[st]
				st.hideWindow = bf.hw && af.hw
				st.createNoWindow = bf.cnw && af.cnw
			}
		}

		walkExpr = func(expr ast.Expr, scope *lexScope, active map[*lexObj]*cmdState, allowSyncHide bool) {
			if expr == nil {
				return
			}
			ast.Inspect(expr, func(n ast.Node) bool {
				if lit, ok := n.(*ast.FuncLit); ok {
					walkClosure(lit, scope, active)
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if _, isExec := isExecCommandCall(call, scope); isExec {
					callSeq++
					st := &cmdState{pos: call.Pos(), arg0: execCommandArg0(fset, call), callIdx: callSeq}
					reportOrAllow(st, true, call.Pos(), "direct call")
					return false
				}
				if allowSyncHide {
					if arg, ok := isHideConsoleCall(call, scope); ok {
						if obj := scope.lookup(arg.Name); obj != nil {
							if st := active[obj]; st != nil {
								st.hideWindow = true
								st.createNoWindow = true
							}
						}
						return false
					}
				}
				// Check launch sites: cmd.Run() / cmd.Start() / cmd.Output() / cmd.CombinedOutput().
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && isExecLaunchMethod(sel.Sel.Name) {
					if id, ok := sel.X.(*ast.Ident); ok {
						if obj := scope.lookup(id.Name); obj != nil {
							if st := active[obj]; st != nil && !st.isHidden() {
								reportOrAllow(st, false, call.Pos(), "launched via "+sel.Sel.Name+" while not hidden")
							}
						}
					}
				}
				return true
			})
		}

		walkCaseClauses := func(clauses []ast.Stmt, swScope *lexScope, swActive map[*lexObj]*cmdState, loops []*loopControl, pendingLabel string, evalList bool) bool {
			before := snapshotCmdFlags(swActive)
			lc := &loopControl{label: pendingLabel}
			innerLoops := append(loops, lc)
			hasDefault := false
			var liveOut []map[*cmdState]hideFlags
			for _, clause := range clauses {
				cc, ok := clause.(*ast.CaseClause)
				if !ok {
					continue
				}
				if cc.List == nil {
					hasDefault = true
				}
				if evalList {
					for _, expr := range cc.List {
						walkExpr(expr, swScope, swActive, false)
					}
				}
				restoreCmdFlags(before)
				term := walkStmts(cc.Body, newLexScope(swScope), cloneActive(swActive), innerLoops)
				if !term {
					liveOut = append(liveOut, snapshotCmdFlags(swActive))
				}
			}
			liveOut = append(liveOut, lc.breakSnapshots...)
			if !hasDefault {
				liveOut = append(liveOut, before)
			}
			if len(liveOut) > 0 {
				for cs := range before {
					m := liveOut[0][cs]
					for _, snap := range liveOut[1:] {
						m = intersectFlags(m, snap[cs])
					}
					cs.hideWindow, cs.createNoWindow = m.hw, m.cnw
				}
			}
			return hasDefault && len(liveOut) == 0
		}

		walkLoopTwoPass := func(before map[*cmdState]hideFlags, loopActive map[*lexObj]*cmdState, loops []*loopControl, pendingLabel string, runIter func(innerLoops []*loopControl) bool) {
			lc := &loopControl{label: pendingLabel}
			innerLoops := append(loops, lc)
			for pass := 0; pass < 2; pass++ {
				term := runIter(innerLoops)
				nextIter := snapshotCmdFlags(loopActive)
				for cs, bf := range before {
					m := bf
					if !term {
						m = intersectFlags(m, nextIter[cs])
					}
					for _, csSnap := range lc.contSnapshots {
						m = intersectFlags(m, csSnap[cs])
					}
					cs.hideWindow, cs.createNoWindow = m.hw, m.cnw
				}
				if pass == 0 {
					lc.breakSnapshots = nil
				}
			}
			afterBody := snapshotCmdFlags(loopActive)
			for cs, bf := range before {
				m := intersectFlags(bf, afterBody[cs])
				for _, br := range lc.breakSnapshots {
					m = intersectFlags(m, br[cs])
				}
				cs.hideWindow, cs.createNoWindow = m.hw, m.cnw
			}
		}

		var walkOneStmt func(stmt ast.Stmt, scope *lexScope, active map[*lexObj]*cmdState, localBindings *[]*cmdState, loops []*loopControl, pendingLabel string) (terminated bool)

		walkOneStmt = func(stmt ast.Stmt, scope *lexScope, active map[*lexObj]*cmdState, localBindings *[]*cmdState, loops []*loopControl, pendingLabel string) bool {
			switch st := stmt.(type) {
			case *ast.LabeledStmt:
				return walkOneStmt(st.Stmt, scope, active, localBindings, loops, st.Label.Name)
			case *ast.AssignStmt:
				for i, rhs := range st.Rhs {
					if call, ok := isExecCommandCall(rhs, scope); ok {
						callSeq++
						arg0 := execCommandArg0(fset, call)
						var varName string
						if i < len(st.Lhs) {
							if id, ok := st.Lhs[i].(*ast.Ident); ok {
								varName = id.Name
							}
						}
						if varName == "" || varName == "_" {
							cs := &cmdState{pos: call.Pos(), arg0: arg0, callIdx: callSeq}
							reportOrAllow(cs, true, call.Pos(), "discarded exec.Command")
							continue
						}
						var obj *lexObj
						if st.Tok == token.DEFINE {
							if existing, ok := scope.objs[varName]; ok {
								if prev := active[existing]; prev != nil {
									reportOrAllow(prev, false, prev.pos, "reassigned before hiding")
								}
								obj = existing
							} else {
								obj = scope.define(varName)
							}
						} else {
							obj = scope.lookup(varName)
							if obj == nil {
								obj = scope.define(varName)
							} else if prev := active[obj]; prev != nil {
								reportOrAllow(prev, false, prev.pos, "reassigned before hiding")
							}
						}
						cs := &cmdState{pos: call.Pos(), varName: varName, arg0: arg0, callIdx: callSeq}
						active[obj] = cs
						*localBindings = append(*localBindings, cs)
						continue
					}
					if i < len(st.Lhs) {
						if sel, ok := st.Lhs[i].(*ast.SelectorExpr); ok {
							if sel.Sel.Name == "SysProcAttr" {
								if id, ok := sel.X.(*ast.Ident); ok {
									if obj := scope.lookup(id.Name); obj != nil {
										if cs := active[obj]; cs != nil {
											cs.hideWindow, cs.createNoWindow = parseSysProcAttrHiding(rhs, winAlias, pkgUintConsts, scope)
										}
									}
								}
							} else if inner, ok := sel.X.(*ast.SelectorExpr); ok && inner.Sel.Name == "SysProcAttr" {
								if id, ok := inner.X.(*ast.Ident); ok {
									if obj := scope.lookup(id.Name); obj != nil {
										if cs := active[obj]; cs != nil {
											switch sel.Sel.Name {
											case "HideWindow":
												if val, ok := rhs.(*ast.Ident); ok && scope.lookup(val.Name) == nil && val.Name == "true" {
													cs.hideWindow = true
												} else {
													cs.hideWindow = false
												}
											case "CreationFlags":
												switch st.Tok {
												case token.OR_ASSIGN:
													if exprGuaranteedCreateNoWindow(rhs, winAlias, pkgUintConsts, scope) {
														cs.createNoWindow = true
													}
												case token.ASSIGN:
													cs.createNoWindow = exprGuaranteedCreateNoWindow(rhs, winAlias, pkgUintConsts, scope)
												default:
													cs.createNoWindow = false
												}
											}
										}
									}
								}
							}
						}
					}
					walkExpr(rhs, scope, active, false)
				}
				if st.Tok == token.DEFINE {
					for _, lhs := range st.Lhs {
						if id, ok := lhs.(*ast.Ident); ok && id.Name != "_" {
							if _, exists := scope.objs[id.Name]; !exists {
								scope.define(id.Name)
							}
						}
					}
				}
			case *ast.ExprStmt:
				walkExpr(st.X, scope, active, true)
			case *ast.IfStmt:
				ifScope := newLexScope(scope)
				ifActive := cloneActive(active)
				ifLocals := []*cmdState{}
				if st.Init != nil {
					walkOneStmt(st.Init, ifScope, ifActive, &ifLocals, loops, "")
				}
				walkExpr(st.Cond, ifScope, ifActive, false)
				before := snapshotCmdFlags(ifActive)
				thenTerm := walkStmts(st.Body.List, newLexScope(ifScope), cloneActive(ifActive), loops)
				thenSnap := snapshotCmdFlags(ifActive)
				restoreCmdFlags(before)
				elseTerm := false
				var elseSnap map[*cmdState]hideFlags
				if st.Else != nil {
					elseTerm = walkStmts([]ast.Stmt{st.Else}, newLexScope(ifScope), cloneActive(ifActive), loops)
					elseSnap = snapshotCmdFlags(ifActive)
					restoreCmdFlags(before)
				}
				for cs, bf := range before {
					switch {
					case elseSnap != nil:
						switch {
						case thenTerm && elseTerm:
							// Both branches exit; post-if is unreachable.
						case thenTerm:
							cs.hideWindow, cs.createNoWindow = elseSnap[cs].hw, elseSnap[cs].cnw
						case elseTerm:
							cs.hideWindow, cs.createNoWindow = thenSnap[cs].hw, thenSnap[cs].cnw
						default:
							m := intersectFlags(thenSnap[cs], elseSnap[cs])
							cs.hideWindow, cs.createNoWindow = m.hw, m.cnw
						}
					default:
						if thenTerm {
							cs.hideWindow, cs.createNoWindow = bf.hw, bf.cnw
						} else {
							m := intersectFlags(bf, thenSnap[cs])
							cs.hideWindow, cs.createNoWindow = m.hw, m.cnw
						}
					}
				}
				for _, b := range ifLocals {
					reportOrAllow(b, false, b.pos, "not hidden before leaving if scope")
				}
				return elseSnap != nil && thenTerm && elseTerm
			case *ast.BlockStmt:
				return walkStmts(st.List, newLexScope(scope), cloneActive(active), loops)
			case *ast.ForStmt:
				forScope := newLexScope(scope)
				forActive := cloneActive(active)
				forLocals := []*cmdState{}
				if st.Init != nil {
					walkOneStmt(st.Init, forScope, forActive, &forLocals, loops, "")
				}
				walkExpr(st.Cond, forScope, forActive, false)
				before := snapshotCmdFlags(forActive)
				walkLoopTwoPass(before, forActive, loops, pendingLabel, func(innerLoops []*loopControl) bool {
					bodyScope := newLexScope(forScope)
					term := walkStmts(st.Body.List, bodyScope, cloneActive(forActive), innerLoops)
					if !term && st.Post != nil {
						postLocals := []*cmdState{}
						walkOneStmt(st.Post, bodyScope, cloneActive(forActive), &postLocals, innerLoops, "")
					}
					return term
				})
				for _, b := range forLocals {
					reportOrAllow(b, false, b.pos, "not hidden before leaving for scope")
				}
			case *ast.RangeStmt:
				walkExpr(st.X, scope, active, false)
				before := snapshotCmdFlags(active)
				walkLoopTwoPass(before, active, loops, pendingLabel, func(innerLoops []*loopControl) bool {
					rScope := newLexScope(scope)
					if st.Tok == token.DEFINE {
						if id, ok := st.Key.(*ast.Ident); ok {
							rScope.define(id.Name)
						}
						if id, ok := st.Value.(*ast.Ident); ok {
							rScope.define(id.Name)
						}
					}
					return walkStmts(st.Body.List, rScope, cloneActive(active), innerLoops)
				})
			case *ast.SwitchStmt:
				swScope := newLexScope(scope)
				swActive := cloneActive(active)
				swLocals := []*cmdState{}
				if st.Init != nil {
					walkOneStmt(st.Init, swScope, swActive, &swLocals, loops, "")
				}
				walkExpr(st.Tag, swScope, swActive, false)
				term := walkCaseClauses(st.Body.List, swScope, swActive, loops, pendingLabel, true)
				for _, b := range swLocals {
					reportOrAllow(b, false, b.pos, "not hidden before leaving switch scope")
				}
				return term
			case *ast.TypeSwitchStmt:
				swScope := newLexScope(scope)
				swActive := cloneActive(active)
				swLocals := []*cmdState{}
				if st.Init != nil {
					walkOneStmt(st.Init, swScope, swActive, &swLocals, loops, "")
				}
				if st.Assign != nil {
					walkOneStmt(st.Assign, swScope, swActive, &swLocals, loops, "")
				}
				term := walkCaseClauses(st.Body.List, swScope, swActive, loops, pendingLabel, false)
				for _, b := range swLocals {
					reportOrAllow(b, false, b.pos, "not hidden before leaving type switch scope")
				}
				return term
			case *ast.SelectStmt:
				before := snapshotCmdFlags(active)
				lc := &loopControl{label: pendingLabel}
				innerLoops := append(loops, lc)
				var liveOut []map[*cmdState]hideFlags
				for _, clause := range st.Body.List {
					cc, ok := clause.(*ast.CommClause)
					if !ok {
						continue
					}
					cScope := newLexScope(scope)
					cActive := cloneActive(active)
					cLocals := []*cmdState{}
					restoreCmdFlags(before)
					if cc.Comm != nil {
						walkOneStmt(cc.Comm, cScope, cActive, &cLocals, innerLoops, "")
					}
					term := walkStmts(cc.Body, cScope, cActive, innerLoops)
					if !term {
						liveOut = append(liveOut, snapshotCmdFlags(active))
					}
					for _, b := range cLocals {
						reportOrAllow(b, false, b.pos, "not hidden before leaving select case")
					}
				}
				liveOut = append(liveOut, lc.breakSnapshots...)
				if len(liveOut) > 0 {
					for cs := range before {
						m := liveOut[0][cs]
						for _, snap := range liveOut[1:] {
							m = intersectFlags(m, snap[cs])
						}
						cs.hideWindow, cs.createNoWindow = m.hw, m.cnw
					}
				}
				return len(st.Body.List) > 0 && len(liveOut) == 0
			case *ast.BranchStmt:
				target := findBranchTarget(loops, st.Label)
				if target != nil {
					snap := snapshotCmdFlags(active)
					switch st.Tok {
					case token.BREAK:
						target.breakSnapshots = append(target.breakSnapshots, snap)
					case token.CONTINUE:
						target.contSnapshots = append(target.contSnapshots, snap)
					}
				}
				return st.Tok == token.BREAK || st.Tok == token.CONTINUE || st.Tok == token.GOTO
			case *ast.DeferStmt:
				// Never treat defer host.HideConsole(cmd) as hiding before launch.
				walkExpr(st.Call, scope, active, false)
			case *ast.GoStmt:
				// Never treat go host.HideConsole(cmd) as hiding before launch.
				walkExpr(st.Call, scope, active, false)
			case *ast.SendStmt:
				walkExpr(st.Chan, scope, active, false)
				walkExpr(st.Value, scope, active, false)
			case *ast.ReturnStmt:
				for _, res := range st.Results {
					walkExpr(res, scope, active, false)
				}
				return true
			case *ast.DeclStmt:
				if gd, ok := st.Decl.(*ast.GenDecl); ok {
					for _, sp := range gd.Specs {
						vs, ok := sp.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for i, val := range vs.Values {
							if call, ok := isExecCommandCall(val, scope); ok && i < len(vs.Names) && vs.Names[i].Name != "_" {
								callSeq++
								obj := scope.define(vs.Names[i].Name)
								cs := &cmdState{pos: call.Pos(), varName: vs.Names[i].Name, arg0: execCommandArg0(fset, call), callIdx: callSeq}
								active[obj] = cs
								*localBindings = append(*localBindings, cs)
								continue
							}
							walkExpr(val, scope, active, false)
						}
						for _, name := range vs.Names {
							if _, exists := scope.objs[name.Name]; !exists {
								scope.define(name.Name)
							}
						}
					}
				}
			}
			return false
		}

		walkStmts = func(stmts []ast.Stmt, scope *lexScope, active map[*lexObj]*cmdState, loops []*loopControl) bool {
			localBindings := []*cmdState{}
			terminated := false
			for _, stmt := range stmts {
				if walkOneStmt(stmt, scope, active, &localBindings, loops, "") {
					terminated = true
					break
				}
			}
			for _, b := range localBindings {
				reportOrAllow(b, false, b.pos, "not hidden before leaving scope")
			}
			return terminated
		}

		rootScope := newLexScope(nil)
		rootScope.defineFieldList(recv)
		if fnType != nil {
			rootScope.defineFieldList(fnType.Params)
			rootScope.defineFieldList(fnType.Results)
		}
		switch r := root.(type) {
		case *ast.BlockStmt:
			walkStmts(r.List, rootScope, map[*lexObj]*cmdState{}, nil)
		case ast.Expr:
			walkExpr(r, rootScope, map[*lexObj]*cmdState{}, false)
		}
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Body != nil {
				checkOwner(formatFuncOwnerName(d), d.Body, d.Type, d.Recv)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, val := range vs.Values {
					name := "init"
					if i < len(vs.Names) {
						name = vs.Names[i].Name
					}
					checkOwner(name, val, nil, nil)
				}
			}
		}
	}
	return issues
}

func findBranchTarget(loops []*loopControl, label *ast.Ident) *loopControl {
	if len(loops) == 0 {
		return nil
	}
	if label == nil {
		return loops[len(loops)-1]
	}
	for i := len(loops) - 1; i >= 0; i-- {
		if loops[i].label == label.Name {
			return loops[i]
		}
	}
	return nil
}
