//! Guest crate for the RLN registration zkVM program.
//!
//! [`program`] holds the registration program's message handler; the binary
//! in `src/bin/` wires it into `lee_core::actor_entrypoint!`.

pub mod fail;
pub mod hash;
pub mod layouts;
pub mod program;
pub mod registration;
