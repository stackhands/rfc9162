`Reader::entries` walks a range of entries and reads each bundle once.
The replay of the run manifests, a seal, a lookup in the unsealed tail and the repair of a run file use it, where they read and decoded a whole bundle for every entry.
