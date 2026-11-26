//! Where a fabric home keeps things, the stable error codes, logging helpers
//! and the version string. Which peer may use which service stays the
//! daemon's decision; nothing here reads a grant.

#[doc(hidden)]
pub mod background_writer;
pub mod error;
mod home;
pub mod log;

pub use home::FabricHome;

/// The build this binary reports, `<version>+<commit>`.
pub fn version_string() -> String {
    format!(
        "{}+{}",
        env!("CARGO_PKG_VERSION"),
        option_env!("FABRIC_BUILD_SHA").unwrap_or("unknown")
    )
}
