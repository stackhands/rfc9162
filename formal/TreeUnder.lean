/-
  Models is_below and under_dir in crates/rfc9162-log/src/sidecar.rs.
  A path is a list of characters, and / separates its components.
-/

/-- The specification: `path` is `dir`, then `/`, then the rest of the path. -/
def liesBelow (dir path : List Char) : Bool :=
  decide (dir.length < path.length) &&
    path.take dir.length == dir &&
    path[dir.length]? == some '/'

def isBelow (dir path : List Char) : Bool :=
  (path.drop dir.length).head? == some '/' && path.take dir.length == dir

def underDir (rows : List (List Char)) (dir : List Char) : List (List Char) :=
  rows.filter (isBelow dir)

def rows : List (List Char) :=
  [ "hosts".toList,
    "ssh".toList,
    "ssh/keys/id".toList,
    "ssh/sshd_config".toList,
    "sshd/other".toList,
    "sshx".toList ]

def dir : List Char := "ssh".toList

theorem every_selected_path_lies_below :
    (underDir rows dir).all (liesBelow dir) = true := by
  decide

theorem every_path_below_is_selected :
    rows.all (fun p => !liesBelow dir p || (underDir rows dir).contains p) = true := by
  decide

theorem under_dir_keeps_tree_order :
    underDir rows dir = [ "ssh/keys/id".toList, "ssh/sshd_config".toList ] := by
  decide

theorem nested_directory_selects_its_paths :
    underDir rows "ssh/keys".toList = [ "ssh/keys/id".toList ] := by
  decide
