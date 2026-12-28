//! Indigo minimal framebuffer UI (Gate 3C layout/input view).
//!
//! Rendering, input and a capability-scoped IPC client: no sockets, no keys,
//! no `/data/indigo-core` access, no background threads. Everything shown
//! comes from a sanitized [`view::ViewModel`] produced by `indigo-core`; the
//! live path in [`ipc`] receives bounded view-model updates and emits typed
//! [`indigo_view_model::UiCommand`] values over the unchanged protocol v3
//! framing. The Gate 3C emulator hooks still default to deterministic
//! fixtures.
//!
//! The 720x1600 surface reserves rows `0..32` for the Violet System band:
//! Indigo must never write a pixel there. The invariant is enforced by
//! [`render::Frame::set_pixel`] / [`render::Frame::fill`] and asserted in
//! tests.
#![deny(unsafe_code)]

pub mod fb;
pub mod font;
pub mod input;
pub mod ipc;
pub mod render;
pub mod text;
pub mod theme;
pub mod view;

pub use input::{UiEvent, UiState};
pub use ipc::{apply_view_model, open_device, UiClient, UiClientEvent, UiIpcError};
pub use render::{frame_hash, render, Frame, Rect};
pub use theme::Theme;
pub use view::{Line, LineKind, Status, ViewModel};

/// Stage 0 placeholder marker kept for the old shell reference; the crate is
/// no longer an empty shell (see `render`, `input`, `text`, `font`).
pub const SHELL_STAGE: &str = "minimal-framebuffer-ui";
