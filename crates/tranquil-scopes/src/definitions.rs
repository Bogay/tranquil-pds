use std::collections::HashMap;
use std::sync::LazyLock;

#[derive(Debug, Clone)]
pub struct ScopeDefinition {
    pub scope: &'static str,
    pub required: bool,
    pub description: &'static str,
    pub display_name: &'static str,
}

pub static SCOPE_DEFINITIONS: LazyLock<HashMap<&'static str, ScopeDefinition>> =
    LazyLock::new(|| {
        let definitions = vec![
            ScopeDefinition {
                scope: "atproto",
                required: true,
                description: "Identity verification and session establishment",
                display_name: "AT Protocol Access",
            },
            ScopeDefinition {
                scope: "transition:generic",
                required: false,
                description: "Generic transition scope for compatibility",
                display_name: "Generic Access",
            },
            ScopeDefinition {
                scope: "transition:chat.bsky",
                required: false,
                description: "Access to Bluesky chat features",
                display_name: "Chat Access",
            },
            ScopeDefinition {
                scope: "transition:email",
                required: false,
                description: "Read your account email address",
                display_name: "Email Access",
            },
            ScopeDefinition {
                scope: "repo:*?action=create",
                required: false,
                description: "Create new records in your repository",
                display_name: "Create Records",
            },
            ScopeDefinition {
                scope: "repo:*?action=update",
                required: false,
                description: "Update existing records in your repository",
                display_name: "Update Records",
            },
            ScopeDefinition {
                scope: "repo:*?action=delete",
                required: false,
                description: "Delete records from your repository",
                display_name: "Delete Records",
            },
            ScopeDefinition {
                scope: "blob:*/*",
                required: false,
                description: "Upload images, videos, and other media files",
                display_name: "Upload Media",
            },
            ScopeDefinition {
                scope: "repo:*",
                required: false,
                description: "Full read and write access to all repository records",
                display_name: "Full Repository Access",
            },
            ScopeDefinition {
                scope: "account:*?action=manage",
                required: false,
                description: "Manage account settings and preferences",
                display_name: "Manage Account",
            },
        ];

        definitions.into_iter().map(|d| (d.scope, d)).collect()
    });

#[allow(dead_code)]
pub fn get_scope_definition(scope: &str) -> Option<&'static ScopeDefinition> {
    SCOPE_DEFINITIONS.get(scope)
}

#[allow(dead_code)]
pub fn is_valid_scope(scope: &str) -> bool {
    SCOPE_DEFINITIONS.contains_key(scope)
}

#[allow(dead_code)]
pub fn get_required_scopes() -> Vec<&'static str> {
    SCOPE_DEFINITIONS
        .values()
        .filter(|d| d.required)
        .map(|d| d.scope)
        .collect()
}

#[allow(dead_code)]
pub fn format_scope_for_display(scope: &str) -> String {
    match get_scope_definition(scope) {
        Some(def) => def.description.to_string(),
        None => format!("Access to {}", scope),
    }
}
