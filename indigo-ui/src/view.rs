//! Compatibility re-export of the shared view model crate.
//!
//! The shared sanitized `ViewModel` types live in the leaf crate
//! `indigo-view-model` so `indigo-core` and `indigo-ui` can both depend on
//! them without `indigo-core` depending on the UI crate. The old
//! `indigo_ui::view::*` paths remain available through this re-export.

pub use indigo_view_model::{Line, LineKind, Status, ViewModel};
