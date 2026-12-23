A pack this version creates is format v3, and the digest of each record covers that record's offset in the file.
A pack stored inside a record is not read as the outer pack.
Packs written as v1 or v2 still open, and compaction of those packs still writes v2.
Releases before 0.16.0 refuse a v3 pack, so programs that share one move to 0.16.0 together.
