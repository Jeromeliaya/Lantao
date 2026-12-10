//! Run the vendored Quinn assembler's own regression tests without adding all
//! of Quinn's upstream development dependencies to Otter's workspace.
//!
//! These path modules compile the exact patched source used by quinn-proto.
//! Only the BTree-backed range set used by the assembler is needed here.

#[allow(dead_code)]
#[rustfmt::skip]
#[path = "../vendor/quinn-proto/src/range_set/btree_range_set.rs"]
mod range_set;

#[allow(dead_code)]
#[rustfmt::skip]
#[path = "../vendor/quinn-proto/src/connection/assembler.rs"]
mod assembler;
