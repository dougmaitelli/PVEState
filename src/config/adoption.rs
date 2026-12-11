use super::{ConfigDocument, LocalPatch};
use crate::{
    reconcile::ResourceId,
    utility::yaml_patch::{MatchBy, Segment},
};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub(crate) struct AdoptionCandidate {
    pub(crate) id: String,
    pub(crate) resource: String,
    pub(crate) field: String,
    pub(crate) local: String,
    pub(crate) captured: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) reason: Option<String>,
    /// A candidate can require a companion edit to pass repository validation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) standalone_error: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) warnings: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) requires_explicit_selection: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub(crate) conflicts_with: Vec<String>,
    #[serde(rename = "patches")]
    pub(crate) preview: Vec<PatchPreview>,
    #[serde(rename = "adoptable", serialize_with = "serialize_capability")]
    patches: Option<Vec<LocalPatch>>,
}

fn serialize_capability<S: serde::Serializer>(
    patches: &Option<Vec<LocalPatch>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_bool(patches.is_some())
}

/// A semantic YAML edit; omitted before/after means absent, not YAML null.
#[derive(Debug, Serialize)]
pub(crate) struct PatchPreview {
    pub(crate) document: &'static str,
    pub(crate) path: Vec<Segment>,
    pub(crate) action: &'static str,
    pub(crate) scope: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) match_by: Option<MatchBy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) before: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) after: Option<serde_json::Value>,
}

impl AdoptionCandidate {
    pub(crate) fn adoptable(
        resource: &ResourceId,
        field: impl Into<String>,
        local: impl Into<String>,
        captured: impl Into<String>,
        patches: Vec<LocalPatch>,
    ) -> Self {
        let field = field.into();
        Self {
            id: format!("{resource}:{field}"),
            resource: resource.to_string(),
            field,
            local: local.into(),
            captured: captured.into(),
            reason: None,
            standalone_error: None,
            warnings: Vec::new(),
            conflicts_with: Vec::new(),
            preview: Vec::new(),
            requires_explicit_selection: false,
            patches: Some(patches),
        }
    }

    pub(crate) fn blocked(
        resource: &ResourceId,
        field: impl Into<String>,
        local: impl Into<String>,
        captured: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        let field = field.into();
        Self {
            id: format!("{resource}:{field}"),
            resource: resource.to_string(),
            field,
            local: local.into(),
            captured: captured.into(),
            reason: Some(reason.into()),
            standalone_error: None,
            warnings: Vec::new(),
            conflicts_with: Vec::new(),
            preview: Vec::new(),
            requires_explicit_selection: false,
            patches: None,
        }
    }

    pub(crate) fn undeclared_guest(resource: &ResourceId, field: impl Into<String>) -> Self {
        Self::blocked(
            resource,
            field,
            "no local guest declaration",
            "saved plan operation",
            "guest is no longer declared in guests.yml; run plan again",
        )
    }

    pub(crate) fn at(mut self, document: ConfigDocument, path: Vec<Segment>) -> Self {
        self.preview.push(PatchPreview {
            document: document.path(),
            path,
            action: "blocked",
            scope: "no write",
            match_by: None,
            before: None,
            after: None,
        });
        self
    }

    pub(crate) const fn is_adoptable(&self) -> bool {
        self.patches.is_some()
    }

    pub(crate) fn patches(&self) -> Option<&[LocalPatch]> {
        self.patches.as_deref()
    }

    pub(crate) fn take_patches(&mut self) -> Option<Vec<LocalPatch>> {
        self.patches.as_mut().map(std::mem::take)
    }
}
