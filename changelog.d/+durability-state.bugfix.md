`Writer::open` and `Writer::open_shared` refuse a store that has entries or tiles and no tree state.
`TreeState::recover` rebuilds that state from the entries and the tiles.
