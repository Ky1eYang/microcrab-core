//! Content admission owns bounded measurement and policy; callers retain locks,
//! identities and commit authority. A decision never asserts absence of effects.
pub(crate) mod embedding;
pub mod image;
pub(crate) mod inbox;
pub(crate) mod input;
mod measurement;
pub(crate) mod model;
pub(crate) mod variables;

use crate::{Error, LimitKind};

/// The independently owned content boundary requesting a bounded decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionSource {
    StateDelivery,
    CustomVariables,
}

/// Exact byte measurement for retained storage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Measurement {
    /// None when this boundary did not measure retained storage.
    pub retained_bytes: Option<usize>,
}

/// A content decision carries no Session identity, locks or mutation capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission {
    pub source: AdmissionSource,
    pub measurement: Measurement,
}

impl Admission {
    pub(crate) fn check(
        source: AdmissionSource,
        kind: LimitKind,
        required: usize,
        budget: usize,
    ) -> Result<Self, Error> {
        crate::budget::check(kind, required, budget)?;
        Ok(Self::measured(source, required))
    }

    fn measured(source: AdmissionSource, required: usize) -> Self {
        Self {
            source,
            measurement: Measurement {
                retained_bytes: Some(required),
            },
        }
    }

    /// Count encoded content without allocating its serialization. On rejection,
    /// required bytes describe the first observed boundary crossing, not a claim
    /// to have traversed the unbounded remainder of the value.
    pub(crate) fn serialized<T: serde::Serialize + ?Sized>(
        source: AdmissionSource,
        kind: LimitKind,
        value: &T,
        budget: usize,
    ) -> Result<Self, Error> {
        let required = measurement::serialized_size(value, Some((kind, budget)))?;
        Ok(Self::measured(source, required))
    }
}
