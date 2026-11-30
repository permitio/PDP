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
struct TenantQueryRequest<'a> {
    query: &'static str,
    input: TenantQueryInput<'a>,
}

#[derive(Serialize)]
struct TenantQueryInput<'a> {
    key: &'a str,
}

#[derive(Deserialize)]
struct TenantQueryResponse {
    /// OPA leaves `result` out when nothing matches.
    #[serde(default)]
    result: Vec<TenantRow>,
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
    let request = TenantQueryRequest {
        query: RESOURCE_INSTANCE_TENANT_QUERY,
        input: TenantQueryInput { key: &key },
    };
    let response: TenantQueryResponse =
        send_raw_request_to_opa(state, "/v1/query", &request).await?;
    Ok(response
        .result
        .into_iter()
        .next()
        .and_then(|row| row.tenant))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::TestFixture;
    use serde_json::json;
    use wiremock::{matchers, Mock, ResponseTemplate};

    /// Looks up the tenant of doc:d1 against a mock OPA that expects exactly this query and
    /// input once, and gives `answer`.
    async fn lookup_doc_d1_tenant(answer: serde_json::Value) -> Option<String> {
        let fixture = TestFixture::new().await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/query"))
            .and(matchers::body_json(json!({
                "query": "tenant := data.resource_instances[input.key].tenant",
                "input": {"key": "doc:d1"}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer))
            .expect(1)
            .mount(&fixture.opa_mock)
            .await;

        let tenant = query_resource_instance_tenant(&fixture.state, "doc", "d1")
            .await
            .expect("the lookup succeeds");
        fixture.opa_mock.verify().await;
        tenant
    }

    #[tokio::test]
    async fn test_tenant_lookup_sends_its_query_and_reads_the_tenant() {
        let tenant = lookup_doc_d1_tenant(json!({"result": [{"tenant": "t1"}]})).await;

        assert_eq!(tenant, Some("t1".to_string()));
    }

    #[tokio::test]
    async fn test_tenant_lookup_reads_a_null_tenant_as_unknown() {
        let tenant = lookup_doc_d1_tenant(json!({"result": [{"tenant": null}]})).await;

        assert_eq!(tenant, None);
    }

    #[tokio::test]
    async fn test_tenant_lookup_reads_no_result_as_unknown() {
        // OPA leaves `result` out when the PDP has no such instance.
        let tenant = lookup_doc_d1_tenant(json!({})).await;

        assert_eq!(tenant, None);
    }
}
