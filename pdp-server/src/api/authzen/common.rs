use crate::api::authzen::schema::AuthZenResource;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The resource type of the subject's tenants in OPA's `user_permissions`. Their entries are keyed
/// `__tenant:<tenant key>`, hold the subject's tenant-level roles there (which may be none), and
/// have no `resource`. OPA returns them when this type is in the query's `resource_types`, and,
/// with ABAC user permissions enabled, for the other requested types too.
pub const TENANT_TYPE: &str = "__tenant";

/// The tenant key in `__tenant:<tenant key>`, or `None` when `key` has no `__tenant:` prefix.
pub fn tenant_key_of(key: &str) -> Option<&str> {
    key.strip_prefix(TENANT_TYPE)?.strip_prefix(':')
}

/// Reads a search request's `resource.properties.tenant`.
///
/// Returns `None` when the property is absent. A value that is not a JSON string is read as its
/// JSON text, so `42` selects the tenant `42`.
pub fn tenant_property(resource: &AuthZenResource) -> Option<String> {
    let tenant = resource.properties.as_ref()?.get("tenant")?;
    Some(match tenant {
        serde_json::Value::String(tenant) => tenant.clone(),
        other => other.to_string(),
    })
}

/// Pagination request parameters. Search results are not paged: the PDP accepts this object,
/// ignores it, and returns every result in one response.
#[derive(Debug, Serialize, Deserialize, ToSchema, Clone, PartialEq)]
pub struct PageRequest {
    /// Token for retrieving the next page of results
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_token: Option<String>,
    /// Maximum number of results to return per page
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<i32>,
}

/// Pagination response parameters
#[derive(Debug, Serialize, Deserialize, ToSchema, Clone, PartialEq)]
pub struct PageResponse {
    /// Token for retrieving the next page of results. An empty string means there are no more
    /// results, which is always the case because every result is returned in one response.
    pub next_token: String,
}
