use crate::opa_client::{send_raw_request_to_opa, ForwardingError};
use crate::state::AppState;
use serde::{Deserialize, Serialize};

/// OPA ad-hoc query for the tenant of one synced resource instance, by its `<type>:<key>`.
///
/// `data.resource_instances` maps `<type>:<key>` to the instance's tenant and attributes. It
/// holds the instances synced from Permit, and the policy reads an instance's tenant from it.
pub(crate) const RESOURCE_INSTANCE_TENANT_QUERY: &str =
    "tenant := data.resource_instances[input.key].tenant";

#[derive(Serialize)]
struct QueryRequest<I> {
    query: &'static str,
    input: I,
}

#[derive(Serialize)]
struct TenantQueryInput<'a> {
    key: &'a str,
}

#[derive(Deserialize)]
struct QueryResponse<R> {
    /// OPA leaves `result` out when nothing matches.
    #[serde(default = "Vec::new")]
    result: Vec<R>,
}

#[derive(Deserialize)]
struct TenantRow {
    tenant: Option<String>,
}

/// Returns the tenant of the synced instance `<resource_type>:<resource_key>`.
///
/// Returns `None` when the PDP has no such instance, or the instance has no tenant.
///
/// # Errors
///
/// Returns a [`ForwardingError`] when the query to OPA fails or its response can't be parsed.
pub async fn query_resource_instance_tenant(
    state: &AppState,
    resource_type: &str,
    resource_key: &str,
) -> Result<Option<String>, ForwardingError> {
    let key = format!("{resource_type}:{resource_key}");
    let request = QueryRequest {
        query: RESOURCE_INSTANCE_TENANT_QUERY,
        input: TenantQueryInput { key: &key },
    };
    let response: QueryResponse<TenantRow> =
        send_raw_request_to_opa(state, "/v1/query", &request).await?;
    Ok(response
        .result
        .into_iter()
        .next()
        .and_then(|row| row.tenant))
}
