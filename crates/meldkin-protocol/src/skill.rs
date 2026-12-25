//! Skill catalog manifest and summary types.

use serde::{Deserialize, Serialize};

/// Commercial/entitlement tier for a skill manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkillTier {
    #[default]
    Free,
    Pro,
}

/// Full manifest parsed from `skills-catalog/<skill-id>/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub default_enabled: bool,
    #[serde(default)]
    pub tier: SkillTier,
    #[serde(default)]
    pub required_tools: Vec<String>,
}

/// Compact representation returned by `list_skills`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub tags: Vec<String>,
    pub tier: SkillTier,
    pub required_tools: Vec<String>,
}

impl From<&SkillManifest> for SkillSummary {
    fn from(manifest: &SkillManifest) -> Self {
        Self {
            id: manifest.id.clone(),
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            description: manifest.description.clone(),
            tags: manifest.tags.clone(),
            tier: manifest.tier,
            required_tools: manifest.required_tools.clone(),
        }
    }
}

/// Response payload returned by `get_skill_instructions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillInstructionsResponse {
    pub id: String,
    pub name: String,
    pub version: String,
    pub instructions: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_defaults_tier_and_required_tools() {
        let json = r#"{
            "id": "minimal",
            "name": "Minimal Skill",
            "version": "0.1.0",
            "description": "Minimal manifest without optional fields."
        }"#;

        let manifest: SkillManifest = serde_json::from_str(json).expect("parse minimal manifest");
        assert_eq!(manifest.tier, SkillTier::Free);
        assert!(manifest.required_tools.is_empty());
        assert!(manifest.tags.is_empty());
        assert!(!manifest.default_enabled);

        let summary = SkillSummary::from(&manifest);
        assert_eq!(summary.id, "minimal");
        assert_eq!(summary.tier, SkillTier::Free);
    }

    #[test]
    fn manifest_round_trip_with_pro_tier() {
        let manifest = SkillManifest {
            id: "deep-audit".to_owned(),
            name: "Deep Audit".to_owned(),
            version: "2.0.0".to_owned(),
            description: "Extended audit workflow.".to_owned(),
            tags: vec!["audit".to_owned()],
            default_enabled: false,
            tier: SkillTier::Pro,
            required_tools: vec!["search_code".to_owned(), "git_audit".to_owned()],
        };

        let value = serde_json::to_value(&manifest).expect("serialize manifest");
        assert_eq!(value["tier"], "pro");
        let decoded: SkillManifest = serde_json::from_value(value).expect("deserialize manifest");
        assert_eq!(decoded, manifest);
    }

    #[test]
    fn sample_catalog_manifests_parse_cleanly() {
        let code_review: SkillManifest = serde_json::from_str(include_str!(
            "../../../skills-catalog/code-review/manifest.json"
        ))
        .expect("parse code-review manifest");
        let arch_audit: SkillManifest = serde_json::from_str(include_str!(
            "../../../skills-catalog/architecture-audit/manifest.json"
        ))
        .expect("parse architecture-audit manifest");

        assert_eq!(code_review.id, "code-review");
        assert_eq!(code_review.tier, SkillTier::Free);
        assert!(code_review.default_enabled);
        assert!(!code_review.required_tools.is_empty());

        assert_eq!(arch_audit.id, "architecture-audit");
        assert_eq!(arch_audit.tier, SkillTier::Free);
        assert!(arch_audit.default_enabled);
        assert!(!arch_audit.required_tools.is_empty());
    }
}
