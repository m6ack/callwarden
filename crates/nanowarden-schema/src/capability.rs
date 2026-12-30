//! `capability-v1` manifest types — a strict mapping of
//! `specs/capability-v1.schema.json` (SCHEMA-v1 §2). One entry per
//! registered tool; field names deliberately align with MCP tool
//! annotations for auto-import (FR-GATE-08).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::policy::{DataLevel, RiskLevel};

/// One registered tool's capability manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub tool: String,
    /// SHA-256 of the tool description at registration time; description
    /// changes re-register and audit (FR-GATE-08). Lowercase hex (64 chars).
    pub description_sha256: String,
    pub risk_level: RiskLevel,
    /// Stable kebab-case access slug (e.g. `read-only`, `write-irreversible`,
    /// `external`); the vocabulary is owned by the registry.
    pub access: String,
    pub data_level: DataLevel,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, ParamSchema>,
    pub mcp_annotations: McpAnnotations,
    /// Issuer slug (e.g. `discover-draft`, `discover-confirmed`).
    pub registered_by: String,
    /// Registration time as epoch milliseconds (u64, host-supplied).
    pub registered_at_ms: u64,
}

/// Registered parameter contract for a single tool parameter
/// (`#/$defs/paramDescriptor` in the JSON Schema).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamSchema {
    #[serde(rename = "type")]
    pub type_: ParamType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_length: Option<u64>,
    #[serde(rename = "enum", default, skip_serializing_if = "Option::is_none")]
    pub enum_: Option<Vec<ParamValue>>,
}

/// JSON parameter types recognized by the validator (GW-003 family).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParamType {
    String,
    Integer,
    Number,
    Boolean,
    Array,
    Object,
}

/// A scalar allowed by a parameter `enum` (string, number or boolean).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ParamValue {
    Str(String),
    Num(f64),
    Bool(bool),
}

/// MCP tool annotations imported at registration (FR-GATE-08). At least
/// one annotation must be present (`minProperties: 1` in the schema).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAnnotations {
    #[serde(
        rename = "readOnlyHint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub read_only_hint: Option<bool>,
    #[serde(
        rename = "destructiveHint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub destructive_hint: Option<bool>,
    #[serde(
        rename = "idempotentHint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub idempotent_hint: Option<bool>,
    #[serde(
        rename = "openWorldHint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub open_world_hint: Option<bool>,
}

/// Lookup outcome for a tool name against the registry. Missing is the
/// default-deny state (bottom line 3, `GW-014`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RegistryLookup<'a> {
    Active(&'a Capability),
    Disabled,
    Missing,
}

/// The capability registry: active manifests plus disabled tool names.
/// Built from validated [`Capability`] entries; unknown tool names always
/// resolve to [`RegistryLookup::Missing`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CapabilityRegistry {
    active: BTreeMap<String, Capability>,
    disabled: BTreeSet<String>,
}

impl CapabilityRegistry {
    /// Build a registry from validated manifests and disabled tool names.
    /// A tool name listed in both sets is invalid (ambiguous state).
    pub fn from_parts(
        active: Vec<Capability>,
        disabled: Vec<String>,
    ) -> Result<Self, crate::WardenError> {
        let mut map = BTreeMap::new();
        for cap in active {
            let key = cap.tool.clone();
            if map.insert(key.clone(), cap).is_some() {
                return Err(crate::WardenError::CapabilityInvalid(format!(
                    "duplicate manifest for tool `{key}`"
                )));
            }
        }
        let mut set = BTreeSet::new();
        for name in disabled {
            if map.contains_key(&name) {
                return Err(crate::WardenError::CapabilityInvalid(format!(
                    "tool `{name}` is both active and disabled"
                )));
            }
            if !set.insert(name) {
                return Err(crate::WardenError::CapabilityInvalid(
                    "duplicate disabled tool name".to_string(),
                ));
            }
        }
        Ok(Self {
            active: map,
            disabled: set,
        })
    }

    pub fn lookup(&self, tool: &str) -> RegistryLookup<'_> {
        if let Some(cap) = self.active.get(tool) {
            return RegistryLookup::Active(cap);
        }
        if self.disabled.contains(tool) {
            RegistryLookup::Disabled
        } else {
            RegistryLookup::Missing
        }
    }

    pub fn active_tools(&self) -> impl Iterator<Item = &str> {
        self.active.keys().map(String::as_str)
    }

    pub fn active_len(&self) -> usize {
        self.active.len()
    }

    pub fn disabled_len(&self) -> usize {
        self.disabled.len()
    }

    /// Nearest active tool name by Levenshtein edit distance (FR-GATE-10
    /// nearest-alternative hint for `GW-001`). Returns `None` when the
    /// registry is empty.
    pub fn nearest_tool(&self, tool: &str) -> Option<&str> {
        self.active_tools()
            .min_by_key(|candidate| edit_distance(candidate, tool))
    }
}

/// Small bounded Levenshtein distance (O(n*m) over short tool names; pure).
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur: Vec<usize> = vec![0; b.len() + 1];
    for i in 1..=a.len() {
        cur[0] = i;
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}
