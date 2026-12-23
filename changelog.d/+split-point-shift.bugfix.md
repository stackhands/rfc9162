`split_point` in the `rfc9162` crate uses the leading-zero shift.
A width above the high bit of `usize` no longer overflows the doubled product.
