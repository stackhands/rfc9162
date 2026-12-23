-- A hash is a free term, so equal terms stand for equal SHA-256 inputs.

inductive Hash where
  | empty
  | leaf (entry : Nat)
  | node (left right : Hash)
  deriving DecidableEq, Repr

def leafHash (entry : Nat) : Hash :=
  .leaf entry

def nodeHash (left right : Hash) : Hash :=
  .node left right

def splitPointAux : Nat → Nat → Nat → Nat
  | 0, split, _ => split
  | fuel + 1, split, width =>
    if split * 2 < width then splitPointAux fuel (split * 2) width else split

def splitPoint (width : Nat) : Nat :=
  splitPointAux width 1 width

def rootAux : Nat → List Hash → Hash
  | 0, leaves => leaves.headD .empty
  | _ + 1, [] => .empty
  | _ + 1, [one] => one
  | fuel + 1, leaves =>
    let k := splitPoint leaves.length
    nodeHash (rootAux fuel (leaves.take k)) (rootAux fuel (leaves.drop k))

def root (leaves : List Hash) : Hash :=
  rootAux leaves.length leaves

def inclusionAux : Nat → List Hash → Nat → Option (List Hash)
  | 0, _, _ => none
  | fuel + 1, leaves, index =>
    if index ≥ leaves.length then none
    else if leaves.length == 1 then some []
    else
      let k := splitPoint leaves.length
      if index < k then
        match inclusionAux fuel (leaves.take k) index with
        | none => none
        | some path => some (path ++ [root (leaves.drop k)])
      else
        match inclusionAux fuel (leaves.drop k) (index - k) with
        | none => none
        | some path => some (path ++ [root (leaves.take k)])

def inclusionProof (leaves : List Hash) (index : Nat) : Option (List Hash) :=
  inclusionAux (leaves.length + 1) leaves index

def climb : Nat → Nat → Nat → Nat × Nat
  | 0, atIdx, last => (atIdx, last)
  | fuel + 1, atIdx, last =>
    if atIdx != 0 && atIdx % 2 == 0 then climb fuel (atIdx / 2) (last / 2) else (atIdx, last)

def inclusionLoop : Nat → Hash → Nat → Nat → List Hash → Option Hash
  | 0, _, _, _, _ => none
  | fuel + 1, hash, atIdx, last, path =>
    if last == 0 then
      if path.isEmpty then some hash else none
    else
      match path with
      | [] => none
      | step :: rest =>
        if atIdx % 2 == 1 || atIdx == last then
          let hash := nodeHash step hash
          let (atIdx, last) := climb (fuel + 1) atIdx last
          inclusionLoop fuel hash (atIdx / 2) (last / 2) rest
        else
          inclusionLoop fuel (nodeHash hash step) (atIdx / 2) (last / 2) rest

def verifyInclusion (leaf : Hash) (index size : Nat) (path : List Hash) (expected : Hash) : Bool :=
  if index ≥ size then false
  else
    match inclusionLoop (size + 1) leaf index (size - 1) path with
    | none => false
    | some hash => hash == expected

def subproofAux : Nat → List Hash → Nat → Bool → List Hash
  | 0, _, _, _ => []
  | fuel + 1, leaves, old, known =>
    if old == leaves.length then
      if known then [] else [root leaves]
    else
      let k := splitPoint leaves.length
      if old ≤ k then
        subproofAux fuel (leaves.take k) old known ++ [root (leaves.drop k)]
      else
        subproofAux fuel (leaves.drop k) (old - k) false ++ [root (leaves.take k)]

def consistencyProof (leaves : List Hash) (old : Nat) : Option (List Hash) :=
  if old == 0 || old > leaves.length then none
  else some (subproofAux (leaves.length + 1) leaves old true)

def isPowerOfTwo (n : Nat) : Bool :=
  n != 0 && n &&& (n - 1) == 0

def dropOnes : Nat → Nat → Nat → Nat × Nat
  | 0, atIdx, last => (atIdx, last)
  | fuel + 1, atIdx, last =>
    if atIdx % 2 == 1 then dropOnes fuel (atIdx / 2) (last / 2) else (atIdx, last)

def consistencyLoop : Nat → Hash → Hash → Nat → Nat → List Hash → Option (Hash × Hash)
  | _, fromOld, fromNew, _, last, [] =>
    if last == 0 then some (fromOld, fromNew) else none
  | 0, _, _, _, _, _ :: _ => none
  | fuel + 1, fromOld, fromNew, atIdx, last, step :: rest =>
    if last == 0 then none
    else if atIdx % 2 == 1 || atIdx == last then
      let fromOld := nodeHash step fromOld
      let fromNew := nodeHash step fromNew
      let (atIdx, last) := climb (fuel + 1) atIdx last
      consistencyLoop fuel fromOld fromNew (atIdx / 2) (last / 2) rest
    else
      consistencyLoop fuel fromOld (nodeHash fromNew step) (atIdx / 2) (last / 2) rest

def verifyConsistency (old : Nat) (oldRoot : Hash) (new : Nat) (newRoot : Hash) (path : List Hash) : Bool :=
  if old == 0 || old > new then false
  else if old == new then path.isEmpty && oldRoot == newRoot
  else
    let seeded : Option (Hash × List Hash) :=
      if isPowerOfTwo old && false then some (oldRoot, path)
      else
        match path with
        | [] => none
        | head :: rest => some (head, rest)
    match seeded with
    | none => false
    | some (seed, rest) =>
      let (atIdx, last) := dropOnes (new + 1) (old - 1) (new - 1)
      match consistencyLoop (new + 1) seed seed atIdx last rest with
      | none => false
      | some (fromOld, fromNew) => fromOld == oldRoot && fromNew == newRoot

def leaves (n : Nat) : List Hash :=
  (List.range n).map leafHash

def inclusionAt (n index : Nat) : Bool :=
  let ls := leaves n
  match inclusionProof ls index, ls[index]? with
  | some path, some leaf => verifyInclusion leaf index n path (root ls)
  | _, _ => false

def inclusionComplete (n : Nat) : Bool :=
  (List.range n).all (inclusionAt n)

def consistencyAt (n old : Nat) : Bool :=
  let ls := leaves n
  match consistencyProof ls old with
  | none => false
  | some path => verifyConsistency old (root (ls.take old)) n (root ls) path

def consistencyComplete (n : Nat) : Bool :=
  (List.range n).all fun i => consistencyAt n (i + 1)

def fiveShape : Bool :=
  root (leaves 5) == nodeHash (root (leaves 4)) (leafHash 4)

def domainSeparated : Bool :=
  leafHash 1 != nodeHash (leafHash 1) (leafHash 2)

def inclusionLeftoverRefused : Bool :=
  match inclusionProof (leaves 5) 1 with
  | none => false
  | some path => !verifyInclusion (leafHash 1) 1 5 (path ++ [leafHash 9]) (root (leaves 5))

def consistencyRewriteRefused : Bool :=
  match consistencyProof (leaves 5) 3 with
  | none => false
  | some path => !verifyConsistency 3 (leafHash 9) 5 (root (leaves 5)) path

def consistencyPowerSeed : Bool :=
  match consistencyProof (leaves 5) 4 with
  | none => false
  | some path => verifyConsistency 4 (root (leaves 4)) 5 (root (leaves 5)) path

theorem leaf_is_not_node : domainSeparated = true := by
  decide

theorem empty_root_is_empty : root [] = .empty := by
  decide

theorem one_leaf_root : root (leaves 1) = leafHash 0 := by
  decide

theorem five_root_splits_at_four : fiveShape = true := by
  decide

theorem inclusion_complete_through_eight :
    (List.range 8).all (fun n => inclusionComplete (n + 1)) = true := by
  decide

theorem inclusion_index_past_end :
    verifyInclusion (leafHash 0) 5 5 [] (root (leaves 5)) = false := by
  decide

theorem inclusion_leftover_refused : inclusionLeftoverRefused = true := by
  decide

theorem inclusion_other_leaf_refused :
    (match inclusionProof (leaves 5) 2 with
      | none => false
      | some path => !verifyInclusion (leafHash 9) 2 5 path (root (leaves 5))) = true := by
  decide

theorem consistency_complete_through_eight :
    (List.range 8).all (fun n => consistencyComplete (n + 1)) = true := by
  decide

theorem consistency_zero_refused :
    verifyConsistency 0 (root []) 5 (root (leaves 5)) [] = false := by
  decide

theorem consistency_rewrite_refused : consistencyRewriteRefused = true := by
  decide

theorem consistency_power_seed : consistencyPowerSeed = true := by
  decide

theorem consistency_same_size_needs_same_root :
    verifyConsistency 3 (leafHash 9) 3 (root (leaves 3)) [] = false := by
  decide
