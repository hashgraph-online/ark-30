//! Public wallet interfaces and encoding shared with the 0.3 authority.
pub use crate::checked;
/// Public signing slots. Plan construction also verifies all issuer signatures.
pub mod signing {
    include!(concat!(env!("OUT_DIR"), "/signing.rs"));
}
#[rustfmt::skip]
#[path = "../../adaptive-0.3/src/host/terms.rs"]
mod terms;
pub use terms::Invoice;
pub(crate) use terms::label;

include!(concat!(env!("OUT_DIR"), "/errors.rs"));
