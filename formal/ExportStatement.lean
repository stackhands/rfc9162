import Lean

/-
  Exports the statement of each named theorem from one module.
  Usage: lean --run ExportStatement.lean MODULE THEOREM...
  Each theorem is written as its type, the declarations that type uses,
  and the axioms its proof uses.
-/

open Lean

partial def levelText : Level → String
  | .zero => "z"
  | .succ l => "(s " ++ levelText l ++ ")"
  | .max a b => "(max " ++ levelText a ++ " " ++ levelText b ++ ")"
  | .imax a b => "(imax " ++ levelText a ++ " " ++ levelText b ++ ")"
  | .param n => "(p " ++ n.toString ++ ")"
  | .mvar _ => "(lmvar)"

def binderText : BinderInfo → String
  | .default => "d"
  | .implicit => "i"
  | .strictImplicit => "si"
  | .instImplicit => "ii"

partial def exprText : Expr → String
  | .bvar i => "(b " ++ toString i ++ ")"
  | .fvar id => "(f " ++ id.name.toString ++ ")"
  | .mvar id => "(m " ++ id.name.toString ++ ")"
  | .sort u => "(sort " ++ levelText u ++ ")"
  | .const n us => "(c " ++ n.toString ++ " [" ++ " ".intercalate (us.map levelText) ++ "])"
  | .app f a => "(app " ++ exprText f ++ " " ++ exprText a ++ ")"
  | .lam n t b bi => "(lam " ++ n.toString ++ " " ++ binderText bi ++ " " ++ exprText t ++ " " ++ exprText b ++ ")"
  | .forallE n t b bi => "(all " ++ n.toString ++ " " ++ binderText bi ++ " " ++ exprText t ++ " " ++ exprText b ++ ")"
  | .letE n t v b _ => "(let " ++ n.toString ++ " " ++ exprText t ++ " " ++ exprText v ++ " " ++ exprText b ++ ")"
  | .lit (.natVal v) => "(nat " ++ toString v ++ ")"
  | .lit (.strVal v) => "(str " ++ v.quote ++ ")"
  | .mdata _ e => exprText e
  | .proj s i e => "(proj " ++ s.toString ++ " " ++ toString i ++ " " ++ exprText e ++ ")"

def kindText : ConstantInfo → String
  | .axiomInfo _ => "axiom"
  | .defnInfo _ => "def"
  | .thmInfo _ => "thm"
  | .opaqueInfo _ => "opaque"
  | .quotInfo _ => "quot"
  | .inductInfo _ => "inductive"
  | .ctorInfo _ => "ctor"
  | .recInfo _ => "rec"

partial def closure (env : Environment) (pending : List Name) (seen : NameSet) : NameSet :=
  match pending with
  | [] => seen
  | n :: rest =>
    if seen.contains n then closure env rest seen
    else
      let seen := seen.insert n
      match env.find? n with
      | none => closure env rest seen
      | some info =>
        let used := Std.TreeSet.toList info.getUsedConstantsAsSet
        closure env (used ++ rest) seen

def sortedNames (s : NameSet) : List Name :=
  (Std.TreeSet.toList s).mergeSort (fun a b => a.toString ≤ b.toString)

def exportTheorem (env : Environment) (name : Name) : IO Unit := do
  let some info := env.find? name | throw (IO.userError s!"missing theorem {name}")
  unless info matches .thmInfo _ do
    throw (IO.userError s!"{name} is not a theorem")
  IO.println s!"theorem {name}"
  IO.println s!"levels {" ".intercalate (info.toConstantVal.levelParams.map Name.toString)}"
  IO.println s!"type {exprText info.toConstantVal.type}"
  let deps := closure env (Std.TreeSet.toList info.toConstantVal.type.getUsedConstantsAsSet) {}
  for d in sortedNames deps do
    if let some dep := env.find? d then
      let value := match dep with
        | .defnInfo v => exprText v.value
        | .inductInfo v => " ".intercalate (v.ctors.map Name.toString)
        | _ => "-"
      IO.println s!"dep {d} {kindText dep} {exprText dep.toConstantVal.type} {value}"
  let all := closure env [name] {}
  for d in sortedNames all do
    if let some (.axiomInfo _) := env.find? d then
      IO.println s!"axiom {d}"
  IO.println "end"

def main (args : List String) : IO UInt32 := do
  match args with
  | [] =>
    IO.eprintln "usage: lean --run ExportStatement.lean MODULE THEOREM..."
    return 2
  | modName :: theorems =>
    initSearchPath (← findSysroot)
    let env ← importModules #[{ module := modName.toName }] {}
    for t in theorems do
      exportTheorem env t.toName
    return 0
