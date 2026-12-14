//! Standard OpenTelemetry head-based deterministic trace sampler.
//! Supports `OTEL_TRACES_SAMPLER` + `OTEL_TRACES_SAMPLER_ARG`:
//! `always_on`, `always_off`, `traceidratio`, `parentbased_always_on`,
//! `parentbased_always_off`, `parentbased_traceidratio`, plus optional
//! `always_sample_errors` override.

use span_export::SpanRecord;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SamplerKind {
    AlwaysOn,
    AlwaysOff,
    TraceIdRatio,
    ParentBasedAlwaysOn,
    ParentBasedAlwaysOff,
    ParentBasedTraceIdRatio,
}

impl SamplerKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "always_on" => Some(Self::AlwaysOn),
            "always_off" => Some(Self::AlwaysOff),
            "traceidratio" => Some(Self::TraceIdRatio),
            "parentbased_always_on" => Some(Self::ParentBasedAlwaysOn),
            "parentbased_always_off" => Some(Self::ParentBasedAlwaysOff),
            "parentbased_traceidratio" => Some(Self::ParentBasedTraceIdRatio),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AlwaysOn => "always_on",
            Self::AlwaysOff => "always_off",
            Self::TraceIdRatio => "traceidratio",
            Self::ParentBasedAlwaysOn => "parentbased_always_on",
            Self::ParentBasedAlwaysOff => "parentbased_always_off",
            Self::ParentBasedTraceIdRatio => "parentbased_traceidratio",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sampler {
    pub kind: SamplerKind,
    pub ratio: f64,
    pub always_sample_errors: bool,
}

impl Default for Sampler {
    fn default() -> Self {
        Self {
            kind: SamplerKind::AlwaysOn,
            ratio: 1.0,
            always_sample_errors: false,
        }
    }
}

impl Sampler {
    #[cfg(test)]
    pub fn new(kind: SamplerKind, ratio: f64, always_sample_errors: bool) -> Self {
        Self {
            kind,
            ratio: ratio.clamp(0.0, 1.0),
            always_sample_errors,
        }
    }

    /// Deterministic TraceIdRatio decision using the lower 64 bits of the W3C trace_id.
    /// Every service in a distributed trace computes the exact same decision for a trace_id.
    fn ratio_accepts(&self, trace_id: &str) -> bool {
        if self.ratio <= 0.0 {
            return false;
        }
        if self.ratio >= 1.0 {
            return true;
        }
        let tail = if trace_id.len() >= 16 {
            &trace_id[trace_id.len() - 16..]
        } else {
            trace_id
        };
        let Ok(val) = u64::from_str_radix(tail, 16) else {
            return true;
        };
        let threshold = (self.ratio * (u64::MAX as f64)) as u64;
        val <= threshold
    }

    /// Returns `true` if `span` should be kept and exported.
    pub fn should_sample(&self, span: &SpanRecord) -> bool {
        if self.always_sample_errors && span.status == "ERROR" {
            return true;
        }
        let has_parent = span.parent_span_id.is_some();
        let parent_sampled = (span.trace_flags & 0x01) != 0;
        match self.kind {
            SamplerKind::AlwaysOn => true,
            SamplerKind::AlwaysOff => false,
            SamplerKind::TraceIdRatio => self.ratio_accepts(&span.trace_id),
            SamplerKind::ParentBasedAlwaysOn => {
                if has_parent { parent_sampled } else { true }
            }
            SamplerKind::ParentBasedAlwaysOff => {
                if has_parent { parent_sampled } else { false }
            }
            SamplerKind::ParentBasedTraceIdRatio => {
                if has_parent {
                    parent_sampled
                } else {
                    self.ratio_accepts(&span.trace_id)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn make_span(trace_id: &str, parent: Option<&str>, flags: u8, status: &str) -> SpanRecord {
        SpanRecord {
            service_name: "svc".into(),
            trace_id: trace_id.into(),
            span_id: "0000000000000001".into(),
            parent_span_id: parent.map(str::to_owned),
            trace_flags: flags,
            kind: "SERVER".into(),
            name: "GET".into(),
            start_unix_ns: 1,
            duration_ns: 10,
            status: status.into(),
            outcome: Some("response".into()),
            attributes: BTreeMap::new(),
        }
    }

    #[test]
    fn deterministic_trace_id_ratio_is_consistent_and_proportional() {
        let s = Sampler::new(SamplerKind::TraceIdRatio, 0.25, false);
        let low = make_span("00000000000000001000000000000000", None, 1, "UNSET");
        let high = make_span("0000000000000000f000000000000000", None, 1, "UNSET");
        assert!(s.should_sample(&low));
        assert!(!s.should_sample(&high));
        // Deterministic across repeated calls
        assert_eq!(s.should_sample(&low), s.should_sample(&low));
        assert_eq!(s.should_sample(&high), s.should_sample(&high));
    }

    #[test]
    fn parentbased_respects_trace_flags_and_error_override() {
        let s = Sampler::new(SamplerKind::ParentBasedTraceIdRatio, 0.0, false);
        let root = make_span("00000000000000001000000000000000", None, 1, "UNSET");
        let child_sampled = make_span("0000000000000000f000000000000000", Some("aaaaaaaaaaaaaaaa"), 1, "UNSET");
        let child_unsampled = make_span("00000000000000001000000000000000", Some("aaaaaaaaaaaaaaaa"), 0, "UNSET");
        assert!(!s.should_sample(&root));
        assert!(s.should_sample(&child_sampled));
        assert!(!s.should_sample(&child_unsampled));

        let err_keep = Sampler::new(SamplerKind::AlwaysOff, 0.0, true);
        let err_span = make_span("0000000000000000f000000000000000", None, 0, "ERROR");
        assert!(err_keep.should_sample(&err_span));
        assert!(!err_keep.should_sample(&root));
    }
}
