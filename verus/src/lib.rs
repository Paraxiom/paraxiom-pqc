//! Verus proofs for `paraxiom_pqc::lms`. This crate has no code of its own: it compiles the
//! library's file `src/lms.rs`, the same text the library compiles, so that Verus can check it.

// Loop invariants are attributes on loops; Verus needs this compiler feature to read them.
#![cfg_attr(verus_only, feature(proc_macro_hygiene))]

#[cfg(verus_only)]
use vstd::prelude::*;

#[path = "../../src/lms.rs"]
pub mod lms;
