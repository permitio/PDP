use crate::api::authzen::common::{
    tenant_key_of, tenant_property, PageRequest, PageResponse, TENANT_TYPE,
};
use crate::api::authzen::errors::AuthZenError;
use crate::api::authzen::schema::{AuthZenAction, AuthZenResource, AuthZenSubject};
use crate::opa_client::resource_instances::query_resource_instance_tenant;
use crate::opa_client::user_permissions::{
    query_user_permissions, UserPermissionsQuery, UserPermissionsResult,
};
use crate::opa_client::ForwardingError;
use crate::openapi::AUTHZEN_TAG;
use crate::state::AppState;
use axum::{
    extract::{Json, State},
    response::{IntoResponse, Response},
};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use utoipa::ToSchema;

/// AuthZen Action Search Request - to find what actions a subject can perform on a resource
#[derive(Debug, Serialize, Deserialize, ToSchema, Clone, PartialEq)]
pub struct ActionSearchRequest {
    /// Subject making the request
    pub subject: AuthZenSubject,
    /// Resource being accessed. `properties.tenant`, when set, limits the search to that
    /// tenant; a value that is not a string is read as its JSON text. A `__tenant` resource's
    /// `id` takes precedence over `properties.tenant`.
    pub resource: AuthZenResource,
    /// Context for the evaluation
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<HashMap<String, serde_json::Value>>,
    /// Pagination parameters
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<PageRequest>,
}

/// AuthZen Action Search Response - contains list of actions the subject can perform on the resource
#[derive(Debug, Serialize, Deserialize, ToSchema, Clone, PartialEq)]
pub struct ActionSearchResponse {
    /// Actions the subject can perform on the resource, named by OPA's permission key
    /// `<resource type>:<action>` (`document:read`), sorted by name, comparing strings by
    /// code point.
    ///
    /// The resource's tenant is `resource.properties.tenant` when given, otherwise the tenant
    /// of the resource instance synced to the PDP. When the tenant is known, only grants in
    /// that tenant count, and they include the actions a tenant-level role grants on the
    /// resource type. OPA lists no permissions for a resource that isn't synced to the PDP, so
    /// such a resource without `properties.tenant` returns no actions.
    ///
    /// With `enable_abac_user_permissions` in the request's `context`, set to any value but
    /// `false`, ABAC rules add actions through the resource's own entry. The actions on the
    /// tenant are those that tenant-level roles grant there, read by a second
    /// `user_permissions` query sent without the flag. The flag has no effect on a search for a
    /// `__tenant` resource.
    ///
    /// For a `__tenant` resource the tenant is its `id`, given as `<key>` or `__tenant:<key>`,
    /// and the results are every permission key in the subject's `user_permissions` entry for
    /// that tenant, on any resource type. Without an `id`, they are every permission key in the
    /// subject's tenant entries, of the tenant in `properties.tenant` when it is given.
    ///
    /// `resource.id` is the resource's key, given as `<key>` or `<type>:<key>`. With a
    /// `resource.id`, only grants on that resource and on its tenant count. Without one,
    /// the results are the union of the actions on every resource of the type that OPA lists
    /// for the subject.
    ///
    /// A listed action need not evaluate to `decision: true` as it is: an evaluation of it
    /// needs the resource's tenant in `properties.tenant`, and the part after `<type>:` as the
    /// action.
    pub results: Vec<AuthZenAction>,
    /// Pagination information
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<PageResponse>,
    /// Optional additional context
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<HashMap<String, serde_json::Value>>,
}

/// The request `context` key that makes OPA's `user_permissions` add ABAC grants.
const ABAC_USER_PERMISSIONS: &str = "enable_abac_user_permissions";

/// The searched resource's key: its `id`, with a `<type>:` prefix removed, so that `d1` and
/// `doc:d1` name the same doc, and `t1` and `__tenant:t1` the same tenant.
fn resource_key(resource: &AuthZenResource) -> Option<&str> {
    let id = resource.id.as_deref()?;
    let prefix = format!("{}:", resource.r#type);
    Some(id.strip_prefix(prefix.as_str()).unwrap_or(id))
}

/// Whether `context` asks OPA's `user_permissions` for ABAC grants. As in the policy, any value
/// of the flag other than `false` does, `null` included.
fn abac_enabled(context: &HashMap<String, serde_json::Value>) -> bool {
    context
        .get(ABAC_USER_PERMISSIONS)
        .is_some_and(|flag| flag != &serde_json::Value::Bool(false))
}

/// The tenant of the searched resource: the key of a `__tenant` resource, otherwise
/// `resource.properties.tenant` when it is given, otherwise the tenant of the resource instance
/// synced to the PDP. `None` when none is known.
async fn resource_tenant(
    state: &AppState,
    resource: &AuthZenResource,
) -> Result<Option<String>, AuthZenError> {
    let resource_type = &resource.r#type;
    let resource_key = resource_key(resource);
    if resource_type == TENANT_TYPE {
        if let Some(tenant) = resource_key {
            return Ok(Some(tenant.to_string()));
        }
    }
    if let Some(tenant) = tenant_property(resource) {
        return Ok(Some(tenant));
    }
    let Some(resource_key) = resource_key else {
        return Ok(None);
    };
    query_resource_instance_tenant(state, resource_type, resource_key)
        .await
        .map_err(|err| {
            // AuthZenError::from logs the error itself.
            log::error!(
                "Failed to look up the tenant of resource type {resource_type:?}, id \
                 {resource_key:?} for an AuthZen action search"
            );
            AuthZenError::from(err)
        })
}

/// The subject's `user_permissions` entries for the searched resource and for its tenant, when
/// the tenant is known.
///
/// `resource_opa_key` is the resource's `<type>:<key>`, the form `user_permissions` takes
/// resources in. For a `__tenant` resource it is `__tenant:<key>`, the form it matches tenants
/// by.
///
/// One query asks for both. With ABAC, it asks for the resource's entries only, and a second
/// query, sent without the ABAC flag, asks for the tenant's. Tenant entries in the first answer
/// and other entries in the second are left out. A search for a `__tenant` resource is one query
/// without ABAC.
async fn query_entries(
    state: &AppState,
    request: ActionSearchRequest,
    tenant: Option<&str>,
    resource_opa_key: Option<&str>,
) -> Result<HashMap<String, UserPermissionsResult>, ForwardingError> {
    let resource_type = request.resource.r#type;
    let searching_tenant = resource_type == TENANT_TYPE;
    let mut context = request.context.unwrap_or_default();
    if searching_tenant && abac_enabled(&context) {
        context.remove(ABAC_USER_PERMISSIONS);
    }
    let abac = abac_enabled(&context);
    let mut resource_types = vec![resource_type];
    if tenant.is_some() && !searching_tenant && !abac {
        resource_types.push(TENANT_TYPE.to_string());
    }
    let query = UserPermissionsQuery {
        user: request.subject.into(),
        tenants: tenant.map(|tenant| vec![tenant.to_string()]),
        resources: resource_opa_key.map(|key| vec![key.to_string()]),
        resource_types: Some(resource_types),
        context: Some(context.clone()),
    };
    let mut entries = query_user_permissions(state, &query).await?;
    if !abac {
        return Ok(entries);
    }

    entries.retain(|opa_key, _| tenant_key_of(opa_key).is_none());
    let Some(tenant) = tenant else {
        return Ok(entries);
    };
    context.remove(ABAC_USER_PERMISSIONS);
    let tenant_query = UserPermissionsQuery {
        resources: Some(vec![format!("{TENANT_TYPE}:{tenant}")]),
        resource_types: Some(vec![TENANT_TYPE.to_string()]),
        context: Some(context),
        ..query
    };
    let mut tenant_entries = query_user_permissions(state, &tenant_query).await?;
    tenant_entries.retain(|opa_key, _| tenant_key_of(opa_key).is_some());
    entries.extend(tenant_entries);
    Ok(entries)
}

#[utoipa::path(
    post,
    path = "/access/v1/search/action",
    tag = AUTHZEN_TAG,
    request_body = ActionSearchRequest,
    params(
        ("Authorization" = String, Header, description = "Authorization header"),
        ("X-Request-ID" = String, Header, description = "Request Identifier"),
    ),
    responses(
        (status = 200, description = "Action search completed successfully", body = ActionSearchResponse),
        (status = 400, description = "Bad Request", body = String),
        (status = 401, description = "Unauthorized", body = String),
        (status = 403, description = "Forbidden", body = String),
        (status = 500, description = "Internal server error", body = String)
    )
)]
pub async fn search_action_handler(
    State(state): State<AppState>,
    Json(request): Json<ActionSearchRequest>,
) -> Response {
    let resource_type = request.resource.r#type.clone();
    let searching_tenant = resource_type == TENANT_TYPE;
    let tenant = match resource_tenant(&state, &request.resource).await {
        Ok(tenant) => tenant,
        Err(authzen_error) => return authzen_error.into_response(),
    };
    // With an id, only the resource's own entry and its tenant's entry describe it.
    let resource_opa_key =
        resource_key(&request.resource).map(|key| format!("{resource_type}:{key}"));
    let tenant_opa_key = tenant
        .as_ref()
        .map(|tenant| format!("{TENANT_TYPE}:{tenant}"));

    let permissions_map = match query_entries(
        &state,
        request,
        tenant.as_deref(),
        resource_opa_key.as_deref(),
    )
    .await
    {
        Ok(permissions_map) => permissions_map,
        Err(err) => {
            log::error!("Failed to process AuthZen action search request: {err:?}");
            return AuthZenError::from(err).into_response();
        }
    };
    // OPA lists permissions as `<resource type>:<action>`. The results are the permissions on
    // the requested resource type, named by the full permission key; a tenant's are all of its
    // permissions.
    let mut action_names = Vec::new();
    let mut untyped_permissions = 0_usize;
    for (opa_key, result) in &permissions_map {
        if let Some(resource_opa_key) = &resource_opa_key {
            let describes_resource =
                opa_key == resource_opa_key || tenant_opa_key.as_ref() == Some(opa_key);
            if !describes_resource {
                continue;
            }
        }
        // OPA applies the tenant filter to role grants, not to ABAC grants.
        if let Some(tenant) = &tenant {
            let in_tenant = result
                .tenant
                .as_ref()
                .is_some_and(|entry_tenant| &entry_tenant.key == tenant);
            if !in_tenant {
                continue;
            }
        }
        if searching_tenant {
            // Only `__tenant:<key>` entries describe tenants.
            if tenant_key_of(opa_key).is_some() {
                action_names.extend(result.permissions.iter().cloned());
            }
            continue;
        }
        for permission in &result.permissions {
            let Some((permission_type, _)) = permission.split_once(':') else {
                untyped_permissions += 1;
                continue;
            };
            if permission_type == resource_type {
                action_names.push(permission.clone());
            }
        }
    }
    // Counted rather than listed: values from OPA's response are not written to the log.
    if untyped_permissions > 0 {
        log::warn!(
            "Ignoring {untyped_permissions} permission(s) from OPA user_permissions that are \
             not <resource type>:<action>"
        );
    }
    action_names.sort();
    action_names.dedup();

    let results = action_names
        .into_iter()
        .map(|name| AuthZenAction {
            name,
            properties: None,
        })
        .collect();

    // Create and return the AuthZen response
    let authzen_response = ActionSearchResponse {
        results,
        page: Some(PageResponse {
            next_token: String::new(),
        }),
        context: None,
    };

    // Return the response
    (StatusCode::OK, Json(authzen_response)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{LogCapture, TestFixture, TestResponse};
    use serde_json::json;
    use wiremock::{matchers, Mock, ResponseTemplate};

    #[tokio::test]
    async fn test_action_search_with_permissions() {
        let fixture = TestFixture::new().await;
        mock_unsynced_instance(&fixture).await;
        // Not what OPA sends: it lists no permissions for doc1, which is not synced to the PDP.
        // The entry tests how the handler reads an answer whose tenant is unknown.
        fixture
            .add_opa_mock(
                http::Method::POST,
                "/v1/data/permit/user_permissions",
                json!({
                    "result": {
                        "permissions": {
                            "document:doc1": {
                                "tenant": null,
                                "resource": null,
                                "permissions": ["document:can_read", "document:can_edit"],
                                "roles": ["editor"]
                            }
                        }
                    }
                }),
                http::StatusCode::OK,
                1,
            )
            .await;

        // Send the request using the fixture's post method
        let response = fixture
            .post(
                "/access/v1/search/action",
                &json!({
                    "subject": {
                        "type": "user",
                        "id": "alice@example.com"
                    },
                    "resource": {
                        "type": "document",
                        "id": "doc1"
                    }
                }),
            )
            .await;

        // Assert the response
        response.assert_ok();

        // Parse the response body
        let search_response: ActionSearchResponse = response.json_as();

        // Print the search response for debugging
        println!("Search response: {search_response:?}");

        // Check the response - should have 2 actions
        assert_eq!(search_response.results.len(), 2);

        // Find the read permission
        let read_action = search_response
            .results
            .iter()
            .find(|action| action.name == "document:can_read")
            .unwrap();
        assert!(read_action.properties.is_none());

        // Find the edit permission
        let edit_action = search_response
            .results
            .iter()
            .find(|action| action.name == "document:can_edit")
            .unwrap();
        assert!(edit_action.properties.is_none());

        // Verify page is present
        assert!(search_response.page.is_some());
    }

    #[tokio::test]
    async fn test_action_search_without_permissions() {
        let fixture = TestFixture::new().await;
        mock_unsynced_instance(&fixture).await;
        fixture
            .add_opa_mock(
                http::Method::POST,
                "/v1/data/permit/user_permissions",
                json!({
                    "result": {
                        "permissions": {}
                    }
                }),
                http::StatusCode::OK,
                1,
            )
            .await;

        // Send the request using the fixture's post method
        let response = fixture
            .post(
                "/access/v1/search/action",
                &json!({
                    "subject": {
                        "type": "user",
                        "id": "bob@example.com"
                    },
                    "resource": {
                        "type": "document",
                        "id": "doc1"
                    }
                }),
            )
            .await;

        // Assert the response
        response.assert_ok();
        let search_response: ActionSearchResponse = response.json_as();
        assert_eq!(search_response.results.len(), 0);
        assert!(search_response.page.is_some());
    }

    #[tokio::test]
    async fn test_action_search_with_pagination() {
        let fixture = TestFixture::new().await;
        mock_unsynced_instance(&fixture).await;
        // Not what OPA sends: it lists no permissions for doc1, which is not synced to the PDP.
        // The entry tests how the handler reads an answer whose tenant is unknown.
        fixture
            .add_opa_mock(
                http::Method::POST,
                "/v1/data/permit/user_permissions",
                json!({
                    "result": {
                        "permissions": {
                            "document:doc1": {
                                "tenant": null,
                                "resource": null,
                                "permissions": ["document:can_read"],
                                "roles": ["viewer"]
                            }
                        }
                    }
                }),
                http::StatusCode::OK,
                1,
            )
            .await;

        // Send the request using the fixture's post method
        let response = fixture
            .post(
                "/access/v1/search/action",
                &json!({
                    "subject": {
                        "type": "user",
                        "id": "alice@example.com"
                    },
                    "resource": {
                        "type": "document",
                        "id": "doc1"
                    },
                    "page": {
                        "size": 10,
                        "next_token": null
                    }
                }),
            )
            .await;

        // Assert the response
        response.assert_ok();

        // Parse the response body
        let search_response: ActionSearchResponse = response.json_as();

        // Print the search response for debugging
        println!("Search response: {search_response:?}");

        // Check the response (should have 1 action)
        assert_eq!(search_response.results.len(), 1);
        assert_eq!(search_response.results[0].name, "document:can_read");

        // Verify page is present
        assert!(search_response.page.is_some());
    }

    #[tokio::test]
    async fn test_action_search_missing_subject_id_is_rejected() {
        // A subject without an id must be rejected, never evaluated as the user ""
        let fixture = TestFixture::new().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(0)
            .mount(&fixture.opa_mock)
            .await;

        let response = fixture.post("/access/v1/search/action", &json!({"subject": {"type": "user"}, "resource": {"type": "document", "id": "123"}})).await;

        response.assert_status(http::StatusCode::UNPROCESSABLE_ENTITY);
        let text = response.text();
        assert!(
            text.contains("subject: missing field `id`"),
            "unexpected error body: {text}"
        );
        fixture.opa_mock.verify().await;
    }

    /// A `user_permissions` OPA result for document doc1 in tenant t1, whose instance and
    /// tenant-level entries list overlapping permissions in no particular order. `Can_admin`
    /// shows that names compare by code point.
    fn overlapping_permissions_response() -> serde_json::Value {
        json!({
            "result": {
                "permissions": {
                    "document:doc1": {
                        "permissions": [
                            "document:can_write", "document:can_read", "document:can_delete",
                            "document:Can_admin", "document:can_archive"
                        ],
                        "roles": ["editor"],
                        "tenant": {"attributes": {}, "key": "t1", "type": "__tenant"}
                    },
                    "__tenant:t1": {
                        "permissions": [
                            "document:can_read", "document:can_share", "document:can_write",
                            "document:can_comment", "document:can_export", "document:can_print"
                        ],
                        "roles": ["viewer"],
                        "tenant": {"attributes": {}, "key": "t1", "type": "__tenant"}
                    }
                }
            }
        })
    }

    /// Answers the tenant lookup of document:doc1 with t1.
    async fn mock_doc1_in_t1(fixture: &TestFixture) {
        let in_t1 = ResponseTemplate::new(200).set_body_json(json!({"result": [{"tenant": "t1"}]}));
        mock_instance_tenant_lookup(fixture, "document:doc1", in_t1, 1).await;
    }

    async fn mock_user_permissions(
        fixture: &TestFixture,
        response: serde_json::Value,
        expected_calls: u64,
    ) {
        fixture
            .add_opa_mock(
                http::Method::POST,
                "/v1/data/permit/user_permissions",
                response,
                http::StatusCode::OK,
                expected_calls,
            )
            .await;
    }

    /// Answers the instance-tenant lookup the way OPA does for a key it has no instance for.
    async fn mock_unsynced_instance(fixture: &TestFixture) {
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/query"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .mount(&fixture.opa_mock)
            .await;
    }

    fn action_search_request() -> serde_json::Value {
        json!({
            "subject": {"type": "user", "id": "alice@example.com"},
            "resource": {"type": "document", "id": "doc1"}
        })
    }

    #[tokio::test]
    async fn test_action_search_sorts_and_deduplicates_results_by_name() {
        let fixture = TestFixture::new().await;
        mock_doc1_in_t1(&fixture).await;
        mock_user_permissions(&fixture, overlapping_permissions_response(), 1).await;

        let response = fixture
            .post("/access/v1/search/action", &action_search_request())
            .await;

        response.assert_ok();
        let search_response: ActionSearchResponse = response.json_as();
        let mut names = Vec::new();
        for action in &search_response.results {
            names.push(action.name.as_str());
        }
        assert_eq!(
            names,
            vec![
                "document:Can_admin",
                "document:can_archive",
                "document:can_comment",
                "document:can_delete",
                "document:can_export",
                "document:can_print",
                "document:can_read",
                "document:can_share",
                "document:can_write",
            ]
        );
    }

    #[tokio::test]
    async fn test_action_search_ignores_page_and_returns_empty_next_token() {
        let fixture = TestFixture::new().await;
        mock_doc1_in_t1(&fixture).await;
        mock_user_permissions(&fixture, overlapping_permissions_response(), 1).await;
        let mut request = action_search_request();
        request["page"] = json!({"size": 1, "next_token": null});

        let response = fixture.post("/access/v1/search/action", &request).await;

        response.assert_ok();
        let body = response.json();
        assert_eq!(body["page"], json!({"next_token": ""}));
        assert_eq!(body["results"].as_array().map(Vec::len), Some(9));
    }

    /// One `user_permissions` entry for `file:a1`, in the shape OPA returns.
    fn file_a1_permissions_response(permissions: &[&str]) -> serde_json::Value {
        json!({
            "result": {
                "permissions": {
                    "file:a1": {
                        "permissions": permissions,
                        "resource": {"attributes": {}, "key": "a1", "type": "file"},
                        "roles": ["owner"],
                        "tenant": {"attributes": {}, "key": "t1", "type": "__tenant"}
                    }
                }
            }
        })
    }

    async fn search_file_a1_actions(fixture: &TestFixture) -> Vec<String> {
        let request = json!({
            "subject": {"type": "user", "id": "frank"},
            "resource": {"type": "file", "id": "a1"}
        });
        let response = fixture.post("/access/v1/search/action", &request).await;
        response.assert_ok();
        let search_response: ActionSearchResponse = response.json_as();
        let mut names = Vec::new();
        for action in search_response.results {
            names.push(action.name);
        }
        names
    }

    #[tokio::test]
    async fn test_action_search_skips_permissions_on_other_types_and_without_a_type() {
        let fixture = TestFixture::new().await;
        mock_unsynced_instance(&fixture).await;
        mock_user_permissions(
            &fixture,
            file_a1_permissions_response(&["file:read", "folder:delete", "filex:read", "share"]),
            1,
        )
        .await;
        let logs = LogCapture::start();

        assert_eq!(search_file_a1_actions(&fixture).await, vec!["file:read"]);
        assert_eq!(
            logs.warnings(),
            vec![
                "WARN Ignoring 1 permission(s) from OPA user_permissions that are not \
                 <resource type>:<action>"
            ]
        );
    }

    #[tokio::test]
    async fn test_action_search_ignores_entries_for_other_resources() {
        let fixture = TestFixture::new().await;
        mock_unsynced_instance(&fixture).await;
        // OPA may return rows for other instances, such as ABAC rows from an older policy.
        let permissions = json!({"result": {"permissions": {
            "doc:d1": {"permissions": ["doc:read"], "roles": []},
            "doc:d2": {"permissions": ["doc:delete"], "roles": []},
            "__tenant:t9": tenant_role_entry("t9", &["doc:write"])
        }}});
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/user_permissions"))
            .and(matchers::body_partial_json(json!({"input": {
                "resources": ["doc:d1"],
                "context": {"enable_abac_user_permissions": true}
            }})))
            .respond_with(ResponseTemplate::new(200).set_body_json(permissions))
            .expect(2)
            .mount(&fixture.opa_mock)
            .await;

        // The id names the same doc with or without its `doc:` prefix.
        for id in ["d1", "doc:d1"] {
            let request = json!({
                "subject": {"type": "user", "id": "alice"},
                "resource": {"type": "doc", "id": id},
                "context": {"enable_abac_user_permissions": true}
            });

            let response = fixture.post("/access/v1/search/action", &request).await;

            assert_eq!(action_names(&response), vec!["doc:read"], "id {id}");
        }
    }

    /// The `input` of every `user_permissions` request OPA received, in order.
    async fn user_permissions_inputs(fixture: &TestFixture) -> Vec<serde_json::Value> {
        fixture
            .opa_request_inputs("/v1/data/permit/user_permissions")
            .await
    }

    #[tokio::test]
    async fn test_action_search_sends_a_tenant_that_is_not_a_string_as_its_text() {
        let fixture = TestFixture::new().await;
        mock_user_permissions(&fixture, json!({"result": {"permissions": {}}}), 4).await;

        for tenant in [json!(42), json!(null), json!(["t1"]), json!({"key": "t1"})] {
            let request = json!({
                "subject": {"type": "user", "id": "frank"},
                "resource": {"type": "file", "id": "a1", "properties": {"tenant": tenant}}
            });
            let response = fixture.post("/access/v1/search/action", &request).await;
            response.assert_ok();
        }

        let mut sent_tenants = Vec::new();
        for input in user_permissions_inputs(&fixture).await {
            sent_tenants.push(input["tenants"].clone());
        }
        assert_eq!(
            sent_tenants,
            vec![
                json!(["42"]),
                json!(["null"]),
                json!(["[\"t1\"]"]),
                json!(["{\"key\":\"t1\"}"]),
            ]
        );
    }

    fn tenant_role_entry(tenant: &str, permissions: &[&str]) -> serde_json::Value {
        json!({
            "permissions": permissions,
            "roles": ["editor"],
            "tenant": {"attributes": {}, "key": tenant, "type": "__tenant"}
        })
    }

    /// Mounts a mock OPA ad-hoc query endpoint that fails the test if it is called.
    async fn mock_no_ad_hoc_query(fixture: &TestFixture) {
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/query"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&fixture.opa_mock)
            .await;
    }

    /// Mounts a mock OPA lookup of the synced instance `key`'s tenant.
    async fn mock_instance_tenant_lookup(
        fixture: &TestFixture,
        key: &str,
        response: ResponseTemplate,
        expected_calls: u64,
    ) {
        use crate::opa_client::resource_instances::RESOURCE_INSTANCE_TENANT_QUERY;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/query"))
            .and(matchers::body_json(json!({
                "query": RESOURCE_INSTANCE_TENANT_QUERY,
                "input": {"key": key}
            })))
            .respond_with(response)
            .with_priority(1)
            .expect(expected_calls)
            .mount(&fixture.opa_mock)
            .await;
    }

    /// Mounts a mock OPA `user_permissions` for alice, an editor in tenant t1, that answers an
    /// action search on doc `resource_key` like the policy: the t1 tenant role when the input
    /// filters by tenant t1 and asks for `__tenant`, and no entries otherwise.
    async fn mock_alice_editor_in_t1(fixture: &TestFixture, resource_key: &str) {
        let editor = tenant_role_entry("t1", &["doc:read", "doc:write", "file:read"]);
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/user_permissions"))
            .and(matchers::body_partial_json(json!({"input": {
                "tenants": ["t1"],
                "resources": [format!("doc:{resource_key}")],
                "resource_types": ["doc", "__tenant"]
            }})))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"result": {"permissions": {"__tenant:t1": editor}}})),
            )
            .with_priority(1)
            .mount(&fixture.opa_mock)
            .await;
        mock_user_permissions(fixture, json!({"result": {"permissions": {}}}), 0).await;
    }

    async fn search_alice_actions(
        fixture: &TestFixture,
        resource: serde_json::Value,
    ) -> TestResponse {
        let request = json!({"subject": {"type": "user", "id": "alice"}, "resource": resource});
        fixture.post("/access/v1/search/action", &request).await
    }

    fn action_names(response: &TestResponse) -> Vec<String> {
        response.assert_ok();
        let search_response: ActionSearchResponse = response.json_as();
        let mut names = Vec::new();
        for action in search_response.results {
            names.push(action.name);
        }
        names
    }

    #[tokio::test]
    async fn test_action_search_includes_tenant_role_actions_for_a_synced_instance() {
        let fixture = TestFixture::new().await;
        let in_t1 = ResponseTemplate::new(200).set_body_json(json!({"result": [{"tenant": "t1"}]}));
        mock_instance_tenant_lookup(&fixture, "doc:d-secret", in_t1, 1).await;
        mock_alice_editor_in_t1(&fixture, "d-secret").await;

        let response =
            search_alice_actions(&fixture, json!({"type": "doc", "id": "d-secret"})).await;

        assert_eq!(action_names(&response), vec!["doc:read", "doc:write"]);
    }

    #[tokio::test]
    async fn test_action_search_takes_the_tenant_from_the_tenant_property() {
        let fixture = TestFixture::new().await;
        let in_t2 = ResponseTemplate::new(200).set_body_json(json!({"result": [{"tenant": "t2"}]}));
        mock_instance_tenant_lookup(&fixture, "doc:d-secret", in_t2, 0).await;
        mock_alice_editor_in_t1(&fixture, "d-secret").await;

        let resource = json!({"type": "doc", "id": "d-secret", "properties": {"tenant": "t1"}});
        let response = search_alice_actions(&fixture, resource).await;

        assert_eq!(action_names(&response), vec!["doc:read", "doc:write"]);
    }

    #[tokio::test]
    async fn test_action_search_without_a_known_tenant_skips_tenant_roles() {
        let fixture = TestFixture::new().await;
        // OPA answers `{}` when it has no instance for the key.
        let unknown = ResponseTemplate::new(200).set_body_json(json!({}));
        mock_instance_tenant_lookup(&fixture, "doc:ghost", unknown, 1).await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/user_permissions"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"result": {"permissions": {}}})),
            )
            .expect(1)
            .mount(&fixture.opa_mock)
            .await;

        let response = search_alice_actions(&fixture, json!({"type": "doc", "id": "ghost"})).await;

        assert_eq!(action_names(&response), Vec::<String>::new());
        let user_permissions_inputs = user_permissions_inputs(&fixture).await;
        assert_eq!(user_permissions_inputs.len(), 1);
        let input = &user_permissions_inputs[0];
        assert_eq!(input["resource_types"], json!(["doc"]));
        assert_eq!(input.get("tenants"), None, "input: {input}");
    }

    #[tokio::test]
    async fn test_action_search_counts_only_grants_in_the_known_tenant() {
        // OPA filters role grants by tenant but returns ABAC grants from any tenant, or with no
        // tenant.
        for abac_tenant in [Some(json!({"attributes": {}, "key": "t2"})), None] {
            let fixture = TestFixture::new().await;
            let mut abac_entry = json!({"permissions": ["doc:delete"], "roles": []});
            if let Some(abac_tenant) = &abac_tenant {
                abac_entry["tenant"] = abac_tenant.clone();
            }
            let permissions = json!({"result": {"permissions": {
                "__tenant:t1": tenant_role_entry("t1", &["doc:read"]),
                "doc:d1": abac_entry
            }}});
            mock_user_permissions(&fixture, permissions, 2).await;

            let response = fixture
                .post("/access/v1/search/action", &abac_flag_request(&json!(true)))
                .await;

            assert_eq!(
                action_names(&response),
                vec!["doc:read"],
                "ABAC entry tenant {abac_tenant:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_action_search_on_a_tenant_lists_every_permission_in_its_entry() {
        for resource in [
            json!({"type": "__tenant", "id": "t1"}),
            json!({"type": "__tenant", "id": "__tenant:t1"}),
            // The id takes precedence over `properties.tenant`.
            json!({"type": "__tenant", "id": "t1", "properties": {"tenant": "t2"}}),
        ] {
            let fixture = TestFixture::new().await;
            let tenant_entry =
                tenant_role_entry("t1", &["file:write", "__tenant:read", "doc:read"]);
            Mock::given(matchers::method("POST"))
                .and(matchers::path("/v1/data/permit/user_permissions"))
                .and(matchers::body_partial_json(json!({"input": {
                    "tenants": ["t1"],
                    "resources": ["__tenant:t1"]
                }})))
                .respond_with(ResponseTemplate::new(200).set_body_json(
                    json!({"result": {"permissions": {"__tenant:t1": tenant_entry}}}),
                ))
                .expect(1)
                .mount(&fixture.opa_mock)
                .await;
            mock_no_ad_hoc_query(&fixture).await;

            let response = search_alice_actions(&fixture, resource.clone()).await;

            assert_eq!(
                action_names(&response),
                vec!["__tenant:read", "doc:read", "file:write"],
                "resource {resource}"
            );
            let inputs = user_permissions_inputs(&fixture).await;
            assert_eq!(inputs.len(), 1);
            assert_eq!(
                inputs[0]["resource_types"],
                json!(["__tenant"]),
                "resource {resource}"
            );
            fixture.opa_mock.verify().await;
        }
    }

    #[tokio::test]
    async fn test_action_search_on_tenants_without_an_id_lists_only_tenant_entries() {
        let fixture = TestFixture::new().await;
        let permissions = json!({"result": {"permissions": {
            "__tenant:t1": tenant_role_entry("t1", &["doc:read"]),
            "__tenant:t2": tenant_role_entry("t2", &["file:write"]),
            "doc:d1": {
                "permissions": ["doc:delete"],
                "resource": {"attributes": {}, "key": "d1", "type": "doc"},
                "roles": ["owner"],
                "tenant": {"attributes": {}, "key": "t1", "type": "__tenant"}
            }
        }}});
        mock_user_permissions(&fixture, permissions, 2).await;
        mock_no_ad_hoc_query(&fixture).await;

        let response = search_alice_actions(&fixture, json!({"type": "__tenant"})).await;
        assert_eq!(action_names(&response), vec!["doc:read", "file:write"]);

        // Without an id, `properties.tenant` selects the tenant.
        let resource = json!({"type": "__tenant", "properties": {"tenant": "t1"}});
        let response = search_alice_actions(&fixture, resource).await;
        assert_eq!(action_names(&response), vec!["doc:read"]);

        fixture.opa_mock.verify().await;
    }

    #[tokio::test]
    async fn test_action_search_with_an_id_that_holds_no_key_lists_nothing() {
        // An id that is empty or only the type's prefix still limits the search to one resource,
        // so the entries of others don't count.
        for (resource_type, id) in [
            ("doc", ""),
            ("doc", "doc:"),
            ("__tenant", ""),
            ("__tenant", "__tenant:"),
        ] {
            let fixture = TestFixture::new().await;
            mock_unsynced_instance(&fixture).await;
            let permissions = json!({"result": {"permissions": {
                "doc:d1": tenant_role_entry("t1", &["doc:read"]),
                "__tenant:t1": tenant_role_entry("t1", &["doc:write"])
            }}});
            mock_user_permissions(&fixture, permissions, 1).await;

            let resource = json!({"type": resource_type, "id": id});
            let response = search_alice_actions(&fixture, resource.clone()).await;

            assert_eq!(
                action_names(&response),
                Vec::<String>::new(),
                "resource {resource}"
            );
            let inputs = user_permissions_inputs(&fixture).await;
            assert_eq!(
                inputs[0]["resources"],
                json!([format!("{resource_type}:")]),
                "resource {resource}"
            );
        }
    }

    /// Mounts mock OPA `user_permissions` answers for an action search on doc:d1 in tenant t1
    /// with ABAC: `resource_answer` for the query on the doc type, and `tenant_answer` for the
    /// query for the t1 tenant entry.
    async fn mock_resource_and_tenant_entry_answers(
        fixture: &TestFixture,
        resource_answer: ResponseTemplate,
        tenant_answer: ResponseTemplate,
    ) {
        for (resource, resource_type, answer) in [
            ("doc:d1", "doc", resource_answer),
            ("__tenant:t1", "__tenant", tenant_answer),
        ] {
            Mock::given(matchers::method("POST"))
                .and(matchers::path("/v1/data/permit/user_permissions"))
                .and(matchers::body_partial_json(json!({"input": {
                    "tenants": ["t1"],
                    "resources": [resource],
                    "resource_types": [resource_type]
                }})))
                .respond_with(answer)
                .expect(1)
                .mount(&fixture.opa_mock)
                .await;
        }
    }

    /// A 200 answer of OPA's `user_permissions` that holds `entries`.
    fn entries_answer(entries: &serde_json::Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({"result": {"permissions": entries}}))
    }

    /// An action search on doc:d1 in tenant t1 with `enable_abac_user_permissions` set to `flag`.
    fn abac_flag_request(flag: &serde_json::Value) -> serde_json::Value {
        json!({
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "doc", "id": "d1", "properties": {"tenant": "t1"}},
            "context": {"enable_abac_user_permissions": flag, "region": "eu"}
        })
    }

    #[tokio::test]
    async fn test_action_search_with_abac_reads_the_tenant_entry_from_a_second_query() {
        // Any value of the flag other than `false` turns ABAC on.
        for flag in [
            json!(true),
            json!("true"),
            json!("false"),
            json!(1),
            json!(0),
            json!(null),
        ] {
            let fixture = TestFixture::new().await;
            // Each answer counts only for the entry its query is for.
            let resource_answer = entries_answer(&json!({
                "doc:d1": tenant_role_entry("t1", &["doc:read"]),
                "__tenant:t1": tenant_role_entry("t1", &["doc:share", "doc:write"])
            }));
            let tenant_answer = entries_answer(&json!({
                "doc:d1": tenant_role_entry("t1", &["doc:delete"]),
                "__tenant:t1": tenant_role_entry("t1", &["doc:write", "file:read"])
            }));
            mock_resource_and_tenant_entry_answers(&fixture, resource_answer, tenant_answer).await;

            let response = fixture
                .post("/access/v1/search/action", &abac_flag_request(&flag))
                .await;

            assert_eq!(
                action_names(&response),
                vec!["doc:read", "doc:write"],
                "flag {flag}"
            );
            let inputs = user_permissions_inputs(&fixture).await;
            assert_eq!(inputs.len(), 2, "flag {flag}");
            assert_eq!(inputs[0]["resource_types"], json!(["doc"]), "flag {flag}");
            assert_eq!(
                inputs[0]["context"],
                json!({"enable_abac_user_permissions": flag, "region": "eu"})
            );
            assert_eq!(inputs[1]["tenants"], json!(["t1"]));
            assert_eq!(inputs[1]["resources"], json!(["__tenant:t1"]));
            assert_eq!(inputs[1]["resource_types"], json!(["__tenant"]));
            assert_eq!(inputs[1]["context"], json!({"region": "eu"}), "flag {flag}");
        }
    }

    #[tokio::test]
    async fn test_action_search_with_the_abac_flag_false_sends_one_query() {
        let fixture = TestFixture::new().await;
        let permissions = json!({"result": {"permissions": {
            "doc:d1": tenant_role_entry("t1", &["doc:read"]),
            "__tenant:t1": tenant_role_entry("t1", &["doc:write"])
        }}});
        mock_user_permissions(&fixture, permissions, 1).await;

        let response = fixture
            .post(
                "/access/v1/search/action",
                &abac_flag_request(&json!(false)),
            )
            .await;

        assert_eq!(action_names(&response), vec!["doc:read", "doc:write"]);
        let inputs = user_permissions_inputs(&fixture).await;
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0]["resource_types"], json!(["doc", "__tenant"]));
        assert_eq!(
            inputs[0]["context"],
            json!({"enable_abac_user_permissions": false, "region": "eu"})
        );
    }

    #[tokio::test]
    async fn test_action_search_fails_when_the_resource_entry_query_fails() {
        for flag in [json!(false), json!(true)] {
            let fixture = TestFixture::new().await;
            // With ABAC on, the tenant's query is not sent after the resource's has failed.
            fixture
                .add_opa_mock(
                    http::Method::POST,
                    "/v1/data/permit/user_permissions",
                    json!({}),
                    http::StatusCode::INTERNAL_SERVER_ERROR,
                    1,
                )
                .await;

            let response = fixture
                .post("/access/v1/search/action", &abac_flag_request(&flag))
                .await;

            response.assert_status(http::StatusCode::INTERNAL_SERVER_ERROR);
            fixture.opa_mock.verify().await;
        }
    }

    #[tokio::test]
    async fn test_action_search_with_abac_fails_when_the_tenant_entry_query_fails() {
        let fixture = TestFixture::new().await;
        let resource_answer = entries_answer(&json!({
            "doc:d1": tenant_role_entry("t1", &["doc:read"])
        }));
        let tenant_answer = ResponseTemplate::new(500);
        mock_resource_and_tenant_entry_answers(&fixture, resource_answer, tenant_answer).await;

        let response = fixture
            .post("/access/v1/search/action", &abac_flag_request(&json!(true)))
            .await;

        response.assert_status(http::StatusCode::INTERNAL_SERVER_ERROR);
        fixture.opa_mock.verify().await;
    }

    #[tokio::test]
    async fn test_action_search_with_abac_and_no_known_tenant_counts_no_tenant_entry() {
        let fixture = TestFixture::new().await;
        let permissions = json!({"result": {"permissions": {
            "doc:d1": tenant_role_entry("t1", &["doc:read"]),
            "__tenant:t1": tenant_role_entry("t1", &["doc:write"])
        }}});
        mock_user_permissions(&fixture, permissions, 1).await;
        let request = json!({
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "doc"},
            "context": {"enable_abac_user_permissions": true}
        });

        let response = fixture.post("/access/v1/search/action", &request).await;

        assert_eq!(action_names(&response), vec!["doc:read"]);
        assert_eq!(user_permissions_inputs(&fixture).await.len(), 1);
    }

    #[tokio::test]
    async fn test_action_search_on_a_tenant_sends_no_abac_flag() {
        let fixture = TestFixture::new().await;
        let permissions = json!({"result": {"permissions": {
            "__tenant:t1": tenant_role_entry("t1", &["doc:read"])
        }}});
        mock_user_permissions(&fixture, permissions, 1).await;
        let request = json!({
            "subject": {"type": "user", "id": "alice"},
            "resource": {"type": "__tenant", "id": "t1"},
            "context": {"enable_abac_user_permissions": true, "region": "eu"}
        });

        let response = fixture.post("/access/v1/search/action", &request).await;

        assert_eq!(action_names(&response), vec!["doc:read"]);
        let inputs = user_permissions_inputs(&fixture).await;
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0]["context"], json!({"region": "eu"}));
    }

    #[tokio::test]
    async fn test_action_search_fails_when_the_tenant_lookup_fails() {
        let fixture = TestFixture::new().await;
        mock_instance_tenant_lookup(&fixture, "doc:d-secret", ResponseTemplate::new(500), 1).await;
        mock_user_permissions(&fixture, json!({"result": {"permissions": {}}}), 0).await;

        let response =
            search_alice_actions(&fixture, json!({"type": "doc", "id": "d-secret"})).await;

        response.assert_status(http::StatusCode::INTERNAL_SERVER_ERROR);
    }
}
