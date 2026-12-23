inductive Kind where
  | dir
  | file
  | symlink
  | absent
  deriving DecidableEq

def opens (_follow : Bool) (kind : Kind) : Bool :=
  match kind with
  | .dir => true
  | .file => true
  | .symlink => true
  | .absent => false

def reads (follow : Bool) (parent name : Kind) : Bool :=
  opens follow parent && (parent = .dir || parent = .symlink) && opens follow name &&
    (name = .file || name = .symlink)

theorem symlink_parent_is_not_read (name : Kind) :
    reads false .symlink name = false := by
  cases name <;> decide

theorem symlink_name_is_not_read (parent : Kind) :
    reads false parent .symlink = false := by
  cases parent <;> decide

theorem regular_file_is_read : reads false .dir .file = true := by
  decide
