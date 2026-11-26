use crate::api::authzen::common::{tenant_property, PageRequest, PageResponse, TENANT_TYPE};
use crate::api::authzen::errors::AuthZenError;
use crate::api::authzen::schema::{AuthZenAction, AuthZenResource, AuthZenSubject};
use crate::opa_client::user_permissions::{query_user_permissions, UserPermissionsQuery};
use crate::openapi::AUTHZEN_TAG;
use crate::state::AppState;
use axum::{
    extract::{Json, State},
    response::{IntoResponse, Response},
};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use utoipa::ToSchema;

/// AuthZen Resource Search Request - to find resources a subject can access
#[derive(Debug, Serialize, Deserialize, ToSchema, Clone, PartialEq)]
pub struct ResourceSearchRequest {
    /// Subject making the request
    pub subject: AuthZenSubject,
    /// Action being performed
    pub action: AuthZenAction,
    /// Resource type to filter by. `properties.tenant`, when set, limits the search to that
    /// tenant; a value that is not a string is read as its JSON text.
    pub resource: AuthZenResource,
    /// Context for the evaluation
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<HashMap<String, serde_json::Value>>,
    /// Pagination parameters
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<PageRequest>,
}

/// AuthZen Resource Search Response - contains list of resources a subject can access
#[derive(Debug, Serialize, Deserialize, ToSchema, Clone, PartialEq)]
pub struct ResourceSearchResponse {
    /// Resources on which the subject can perform the action, one per type and id, sorted by
    /// type, then id, comparing strings by code point.
    ///
    /// A tenant-level role does not list the resources of its tenant: the results are the
    /// resources that OPA's `user_permissions` lists for the subject.
    ///
    /// Resources granted only by ABAC rules are listed when the request's `context` has
    /// `enable_abac_user_permissions: true`, and are returned without properties.
    ///
    /// A search for the `__tenant` type returns every tenant synced to the PDP in which the
    /// subject holds a tenant-level role, whatever the requested action, with the tenant's key as
    /// `id` and its attributes as `properties` (left out when empty). A tenant where the subject
    /// is only a member, or holds only a resource-instance role, is not returned. A returned
    /// tenant need not evaluate to `decision: true` for the action, so a caller must not gate an
    /// action on these results.
    pub results: Vec<AuthZenResource>,
    /// Pagination information
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page: Option<PageResponse>,
    /// Optional additional context
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<HashMap<String, serde_json::Value>>,
}

fn user_permissions_query(
    req: ResourceSearchRequest,
    tenant: Option<String>,
) -> UserPermissionsQuery {
    UserPermissionsQuery {
        user: req.subject.into(),
        tenants: tenant.map(|tenant| vec![tenant]),
        resources: None,
        resource_types: Some(vec![req.resource.r#type]),
        context: req.context,
    }
}

fn non_empty(
    attributes: HashMap<String, serde_json::Value>,
) -> Option<HashMap<String, serde_json::Value>> {
    if attributes.is_empty() {
        None
    } else {
        Some(attributes)
    }
}

#[utoipa::path(
    post,
    path = "/access/v1/search/resource",
    tag = AUTHZEN_TAG,
    request_body = ResourceSearchRequest,
    params(
        ("Authorization" = String, Header, description = "Authorization header"),
        ("X-Request-ID" = String, Header, description = "Request Identifier"),
    ),
    responses(
        (status = 200, description = "Resource search completed successfully", body = ResourceSearchResponse),
        (status = 400, description = "Bad Request", body = String),
        (status = 401, description = "Unauthorized", body = String),
        (status = 403, description = "Forbidden", body = String),
        (status = 500, description = "Internal server error", body = String)
    )
)]
pub async fn search_resource_handler(
    State(state): State<AppState>,
    Json(request): Json<ResourceSearchRequest>,
) -> Response {
    let resource_type = request.resource.r#type.clone();
    let action = request.action.name.clone();
    let searching_tenants = resource_type == TENANT_TYPE;
    let tenant = tenant_property(&request.resource);
    let query = user_permissions_query(request, tenant.clone());

    // Query OPA using the existing function
    let permissions = match query_user_permissions(&state, &query).await {
        Ok(permissions) => permissions,
        Err(err) => {
            log::error!("Failed to process AuthZen resource search request: {err:?}");
            let authzen_error = AuthZenError::from(err);
            return authzen_error.into_response();
        }
    };

    // `permissions` is a HashMap, so it iterates in a different order on every call. Reading it
    // in OPA key order means that when several entries describe the same resource, the same
    // one (the first by OPA key) supplies the properties every time.
    let permissions: BTreeMap<_, _> = permissions.into_iter().collect();

    // Keyed by (type, id): one result per resource, sorted by type, then id.
    let mut unique_resources = BTreeMap::new();
    // OPA lists permissions as `<resource type>:<action>`.
    let required_permission = format!("{resource_type}:{action}");
    let mut unparsable_entries = 0_usize;
    for (opa_key, perm) in permissions {
        // OPA applies the tenant filter to role grants, not to ABAC grants.
        if let Some(tenant) = &tenant {
            let in_tenant = perm
                .tenant
                .as_ref()
                .is_some_and(|entry_tenant| &entry_tenant.key == tenant);
            if !in_tenant {
                continue;
            }
        }
        if searching_tenants {
            // A `__tenant` search lists the tenants in which the subject holds a tenant-level
            // role, whatever the action, so a caller must not gate an action on it. Only
            // `__tenant:<key>` entries describe tenants, and the result is the entry's `tenant`.
            let is_tenant_entry = opa_key
                .strip_prefix(TENANT_TYPE)
                .is_some_and(|rest| rest.starts_with(':'));
            if !is_tenant_entry {
                continue;
            }
            let Some(tenant_details) = perm.tenant.filter(|details| !details.key.is_empty()) else {
                unparsable_entries += 1;
                continue;
            };
            unique_resources
                .entry((TENANT_TYPE.to_string(), tenant_details.key.clone()))
                .or_insert_with(|| AuthZenResource {
                    r#type: TENANT_TYPE.to_string(),
                    id: Some(tenant_details.key),
                    properties: non_empty(tenant_details.attributes),
                });
            continue;
        }
        // An instance granted only by ABAC rules has no `resource` in its entry, so its type
        // and id come from the `<type>:<key>` OPA key, and it has no properties.
        let (entry_type, entry_key, attributes) = match perm.resource {
            Some(resource_details) => (
                resource_details.r#type,
                resource_details.key,
                resource_details.attributes,
            ),
            None => {
                let Some((entry_type, entry_key)) = opa_key.split_once(':') else {
                    unparsable_entries += 1;
                    continue;
                };
                (
                    entry_type.to_string(),
                    entry_key.to_string(),
                    HashMap::new(),
                )
            }
        };
        // An entry of another type is not a result, whatever it grants. This also keeps the
        // `__tenant:<key>` entries out of a search for another type.
        if entry_type != resource_type || !perm.permissions.contains(&required_permission) {
            continue;
        }
        unique_resources
            .entry((entry_type.clone(), entry_key.clone()))
            .or_insert_with(|| AuthZenResource {
                r#type: entry_type,
                id: Some(entry_key),
                properties: non_empty(attributes),
            });
    }
    // Counted rather than listed: values from OPA's response are not written to the log.
    if unparsable_entries > 0 {
        log::warn!(
            "Ignoring {unparsable_entries} user_permissions entr(ies) from OPA that have no \
             resource and a key that is not <resource type>:<resource key>, or no tenant key"
        );
    }

    let results = unique_resources.into_values().collect();

    // Create the response
    let response = ResourceSearchResponse {
        results,
        page: Some(PageResponse {
            next_token: String::new(),
        }),
        context: None,
    };

    (StatusCode::OK, Json(response)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{LogCapture, TestFixture};
    use serde_json::json;
    use wiremock::{matchers, Mock, ResponseTemplate};

    #[tokio::test]
    async fn test_resource_search_with_permissions() {
        // Setup test fixture
        let fixture = TestFixture::new().await;

        // Test AuthZen request
        let test_request = json!({
            "subject": {
                "type": "user",
                "id": "alice@example.com"
            },
            "action": {
                "name": "can_read"
            },
            "resource": {
                "type": "document",
            }
        });

        // Mock OPA response with permissions
        let mock_response = json!({
            "result": {
                "permissions": {
                    "document:doc1": {
                        "tenant": {
                            "key": "tenant1",
                            "attributes": {}
                        },
                        "resource": {
                            "key": "doc1",
                            "type": "document",
                            "attributes": {
                                "title": "Important Document"
                            }
                        },
                        "permissions": ["document:can_read", "document:can_edit"],
                        "roles": ["editor"]
                    },
                    "document:doc2": {
                        "tenant": {
                            "key": "tenant1",
                            "attributes": {}
                        },
                        "resource": {
                            "key": "doc2",
                            "type": "document",
                            "attributes": {
                                "title": "Another Document"
                            }
                        },
                        "permissions": ["document:can_read"],
                        "roles": ["viewer"]
                    }
                }
            }
        });

        // Set up the mock response
        fixture
            .add_opa_mock(
                http::Method::POST,
                "/v1/data/permit/user_permissions",
                mock_response,
                http::StatusCode::OK,
                1,
            )
            .await;

        // Send the request using the fixture's post method
        let response = fixture
            .post("/access/v1/search/resource", &test_request)
            .await;

        // Assert the response
        response.assert_ok();

        // Parse the response body
        let search_response: ResourceSearchResponse = response.json_as();

        // Check the response - should have 2 unique resources
        assert_eq!(search_response.results.len(), 2);

        // Find the first document
        let doc1 = search_response
            .results
            .iter()
            .find(|res| res.id == Some("doc1".to_string()))
            .unwrap();
        assert_eq!(doc1.r#type, "document");
        assert!(doc1.properties.is_some());
        assert_eq!(
            doc1.properties.as_ref().unwrap().get("title").unwrap(),
            "Important Document"
        );

        // Find the second document
        let doc2 = search_response
            .results
            .iter()
            .find(|res| res.id == Some("doc2".to_string()))
            .unwrap();
        assert_eq!(doc2.r#type, "document");
        assert!(doc2.properties.is_some());
        assert_eq!(
            doc2.properties.as_ref().unwrap().get("title").unwrap(),
            "Another Document"
        );

        // Verify page is present
        assert!(search_response.page.is_some());
    }

    #[tokio::test]
    async fn test_resource_search_without_permissions() {
        // Setup test fixture
        let fixture = TestFixture::new().await;

        // Test AuthZen request
        let test_request = json!({
            "subject": {
                "type": "user",
                "id": "bob@example.com"
            },
            "action": {
                "name": "can_read"
            },
            "resource": {
                "type": "document",
                "id": ""
            }
        });

        // Mock OPA response with no permissions
        let mock_response = json!({
            "result": {
                "permissions": {}
            }
        });

        // Set up the mock response
        fixture
            .add_opa_mock(
                http::Method::POST,
                "/v1/data/permit/user_permissions",
                mock_response,
                http::StatusCode::OK,
                1,
            )
            .await;

        // Send the request using the fixture's post method
        let response = fixture
            .post("/access/v1/search/resource", &test_request)
            .await;

        // Assert the response
        response.assert_ok();

        // Parse the response body
        let search_response: ResourceSearchResponse = response.json_as();

        // Check the response (should be empty)
        assert_eq!(search_response.results.len(), 0);

        // Verify page is present
        assert!(search_response.page.is_some());
    }

    #[tokio::test]
    async fn test_resource_search_with_action_filter() {
        // Setup test fixture
        let fixture = TestFixture::new().await;

        // Test AuthZen request with action filter
        let test_request = json!({
            "subject": {
                "type": "user",
                "id": "alice@example.com"
            },
            "action": {
                "name": "can_read"
            },
            "resource": {
                "type": "document",
                "id": ""
            }
        });

        // Mock OPA response with permissions
        let mock_response = json!({
            "result": {
                "permissions": {
                    "document:doc1": {
                        "tenant": {
                            "key": "tenant1",
                            "attributes": {}
                        },
                        "resource": {
                            "key": "doc1",
                            "type": "document",
                            "attributes": {
                                "title": "Important Document"
                            }
                        },
                        "permissions": ["document:can_read"],
                        "roles": ["viewer"]
                    }
                }
            }
        });

        // Set up the mock response
        fixture
            .add_opa_mock(
                http::Method::POST,
                "/v1/data/permit/user_permissions",
                mock_response,
                http::StatusCode::OK,
                1,
            )
            .await;

        // Send the request using the fixture's post method
        let response = fixture
            .post("/access/v1/search/resource", &test_request)
            .await;

        // Assert the response
        response.assert_ok();

        // Parse the response body
        let search_response: ResourceSearchResponse = response.json_as();

        // Check the response (should have 1 resource)
        assert_eq!(search_response.results.len(), 1);

        // Verify resource details
        let doc = &search_response.results[0];
        assert_eq!(doc.id, Some("doc1".to_string()));
        assert_eq!(doc.r#type, "document");

        // Verify page is present
        assert!(search_response.page.is_some());
    }

    #[tokio::test]
    async fn test_resource_search_with_pagination() {
        // Setup test fixture
        let fixture = TestFixture::new().await;

        // Test AuthZen request with pagination
        let test_request = json!({
            "subject": {
                "type": "user",
                "id": "alice@example.com"
            },
            "action": {
                "name": "can_read"
            },
            "resource": {
                "type": "document",
            },
            "page": {
                "size": 10,
                "next_token": null
            }
        });

        // Mock OPA response with permissions
        let mock_response = json!({
            "result": {
                "permissions": {
                    "document:doc1": {
                        "tenant": {
                            "key": "tenant1",
                            "attributes": {}
                        },
                        "resource": {
                            "key": "doc1",
                            "type": "document",
                            "attributes": {
                                "title": "Important Document"
                            }
                        },
                        "permissions": ["document:can_read", "document:can_edit"],
                        "roles": ["editor"]
                    }
                }
            }
        });

        // Set up the mock response
        fixture
            .add_opa_mock(
                http::Method::POST,
                "/v1/data/permit/user_permissions",
                mock_response,
                http::StatusCode::OK,
                1,
            )
            .await;

        // Send the request using the fixture's post method
        let response = fixture
            .post("/access/v1/search/resource", &test_request)
            .await;

        // Assert the response
        response.assert_ok();

        // Parse the response body
        let search_response: ResourceSearchResponse = response.json_as();

        // Check the response
        assert_eq!(search_response.results.len(), 1);

        // Verify page is present
        assert!(search_response.page.is_some());
    }

    #[tokio::test]
    async fn test_resource_search_missing_subject_id_is_rejected() {
        // A subject without an id must be rejected, never evaluated as the user ""
        let fixture = TestFixture::new().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(0)
            .mount(&fixture.opa_mock)
            .await;

        let response = fixture.post("/access/v1/search/resource", &json!({"subject": {"type": "user"}, "resource": {"type": "document"}, "action": {"name": "can_read"}})).await;

        response.assert_status(http::StatusCode::UNPROCESSABLE_ENTITY);
        let text = response.text();
        assert!(
            text.contains("subject: missing field `id`"),
            "unexpected error body: {text}"
        );
        fixture.opa_mock.verify().await;
    }

    /// One `user_permissions` entry for a resource instance, in the shape OPA returns.
    fn instance_entry(
        resource_type: &str,
        resource_key: &str,
        attributes: serde_json::Value,
        permissions: &[&str],
    ) -> serde_json::Value {
        json!({
            "permissions": permissions,
            "resource": {"attributes": attributes, "key": resource_key, "type": resource_type},
            "roles": ["viewer"],
            "tenant": {"attributes": {}, "key": "tenant1", "type": "__tenant"}
        })
    }

    /// An instance entry that grants `can_read` on the resource.
    fn permission_entry(
        resource_type: &str,
        resource_key: &str,
        attributes: serde_json::Value,
    ) -> serde_json::Value {
        let can_read = format!("{resource_type}:can_read");
        instance_entry(resource_type, resource_key, attributes, &[&can_read])
    }

    /// A `user_permissions` OPA result whose entries are in no particular order. Ids such as
    /// `doc-10` and `Doc-9` sort by code point, not by number or case. `document:shared`
    /// appears under three OPA keys with different attributes. `folder:doc-1` is of another
    /// type. The tenant-level entry has no resource and grants an action other than `can_read`.
    fn unordered_permissions_response() -> serde_json::Value {
        json!({
            "result": {
                "permissions": {
                    "document:doc-2": permission_entry("document", "doc-2", json!({})),
                    "folder:doc-1": permission_entry("folder", "doc-1", json!({})),
                    "document:doc-10": permission_entry("document", "doc-10", json!({})),
                    "shared-copy-b": permission_entry("document", "shared", json!({"copy": "b"})),
                    "document:Doc-9": permission_entry("document", "Doc-9", json!({})),
                    "document:doc-1": permission_entry("document", "doc-1", json!({})),
                    "shared-copy-c": permission_entry("document", "shared", json!({"copy": "c"})),
                    "document:doc-3": permission_entry("document", "doc-3", json!({})),
                    "shared-copy-a": permission_entry("document", "shared", json!({"copy": "a"})),
                    "document:doc-11": permission_entry("document", "doc-11", json!({})),
                    "__tenant:tenant1": {
                        "permissions": ["document:can_share"],
                        "roles": ["sharer"],
                        "tenant": {"attributes": {}, "key": "tenant1", "type": "__tenant"}
                    }
                }
            }
        })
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

    fn resource_search_request() -> serde_json::Value {
        json!({
            "subject": {"type": "user", "id": "alice@example.com"},
            "action": {"name": "can_read"},
            "resource": {"type": "document"}
        })
    }

    #[tokio::test]
    async fn test_resource_search_sorts_results_by_type_then_id() {
        let fixture = TestFixture::new().await;
        mock_user_permissions(&fixture, unordered_permissions_response(), 1).await;

        let response = fixture
            .post("/access/v1/search/resource", &resource_search_request())
            .await;

        response.assert_ok();
        let search_response: ResourceSearchResponse = response.json_as();
        let mut results = Vec::new();
        for resource in &search_response.results {
            results.push((resource.r#type.as_str(), resource.id.as_deref()));
        }
        assert_eq!(
            results,
            vec![
                ("document", Some("Doc-9")),
                ("document", Some("doc-1")),
                ("document", Some("doc-10")),
                ("document", Some("doc-11")),
                ("document", Some("doc-2")),
                ("document", Some("doc-3")),
                ("document", Some("shared")),
            ]
        );
    }

    #[tokio::test]
    async fn test_resource_search_returns_one_result_per_resource() {
        let fixture = TestFixture::new().await;
        mock_user_permissions(&fixture, unordered_permissions_response(), 1).await;

        let response = fixture
            .post("/access/v1/search/resource", &resource_search_request())
            .await;

        response.assert_ok();
        let search_response: ResourceSearchResponse = response.json_as();
        let mut shared = Vec::new();
        for resource in &search_response.results {
            if resource.id.as_deref() == Some("shared") {
                shared.push(resource);
            }
        }
        assert_eq!(shared.len(), 1, "expected one `shared` result: {shared:?}");
        let expected_properties = HashMap::from([("copy".to_string(), json!("a"))]);
        assert_eq!(
            shared[0].properties.as_ref(),
            Some(&expected_properties),
            "the entry whose OPA key sorts first supplies the properties"
        );
    }

    #[tokio::test]
    async fn test_resource_search_repeated_calls_return_identical_bodies() {
        const CALLS: u64 = 10;
        let fixture = TestFixture::new().await;
        mock_user_permissions(&fixture, unordered_permissions_response(), CALLS).await;

        let first = fixture
            .post("/access/v1/search/resource", &resource_search_request())
            .await;
        first.assert_ok();
        for call in 2..=CALLS {
            let response = fixture
                .post("/access/v1/search/resource", &resource_search_request())
                .await;
            response.assert_ok();
            assert_eq!(
                response.text(),
                first.text(),
                "call {call} returned a different body than call 1"
            );
        }
    }

    #[tokio::test]
    async fn test_resource_search_ignores_page_and_returns_empty_next_token() {
        let fixture = TestFixture::new().await;
        mock_user_permissions(&fixture, unordered_permissions_response(), 1).await;
        let mut request = resource_search_request();
        request["page"] = json!({"size": 1, "next_token": null});

        let response = fixture.post("/access/v1/search/resource", &request).await;

        response.assert_ok();
        let body = response.json();
        assert_eq!(body["page"], json!({"next_token": ""}));
        assert_eq!(body["results"].as_array().map(Vec::len), Some(7));
    }

    /// `user_permissions` as OPA returns it for frank with `resource_types: ["file"]`: a reader
    /// on a1 and b1, an owner of a2, and an auditor on c1, whose only action starts with `read`.
    fn frank_file_permissions_response() -> serde_json::Value {
        json!({
            "result": {
                "permissions": {
                    "file:a1": instance_entry("file", "a1", json!({}), &["file:read"]),
                    "file:a2": instance_entry("file", "a2", json!({}), &["file:read", "file:delete"]),
                    "file:b1": instance_entry("file", "b1", json!({}), &["file:read"]),
                    "file:c1": instance_entry("file", "c1", json!({}), &["file:read_all"])
                }
            }
        })
    }

    async fn search_file_ids(fixture: &TestFixture, action: &str) -> Vec<String> {
        let request = json!({
            "subject": {"type": "user", "id": "frank"},
            "action": {"name": action},
            "resource": {"type": "file"}
        });
        let response = fixture.post("/access/v1/search/resource", &request).await;
        response.assert_ok();
        let search_response: ResourceSearchResponse = response.json_as();
        let mut ids = Vec::new();
        for resource in search_response.results {
            ids.push(resource.id.unwrap_or_default());
        }
        ids
    }

    #[tokio::test]
    async fn test_resource_search_returns_only_resources_that_allow_the_action() {
        let fixture = TestFixture::new().await;
        mock_user_permissions(&fixture, frank_file_permissions_response(), 2).await;

        assert_eq!(search_file_ids(&fixture, "delete").await, vec!["a2"]);
        assert_eq!(
            search_file_ids(&fixture, "read").await,
            vec!["a1", "a2", "b1"]
        );
    }

    #[tokio::test]
    async fn test_resource_search_returns_nothing_when_no_resource_allows_the_action() {
        let fixture = TestFixture::new().await;
        let reader_only = json!({
            "result": {
                "permissions": {
                    "file:a1": instance_entry("file", "a1", json!({}), &["file:read"]),
                    "file:a2": instance_entry("file", "a2", json!({}), &["file:read"]),
                    "file:b1": instance_entry("file", "b1", json!({}), &["file:read"])
                }
            }
        });
        mock_user_permissions(&fixture, reader_only, 1).await;

        assert_eq!(
            search_file_ids(&fixture, "delete").await,
            Vec::<String>::new()
        );
    }

    /// Mounts a mock OPA `user_permissions` that answers like the policy: `response` when the
    /// input's tenant filter is `[tenant]`, and no entries for any other tenant filter.
    async fn mock_user_permissions_in_tenant(
        fixture: &TestFixture,
        tenant: &str,
        response: serde_json::Value,
    ) {
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/user_permissions"))
            .and(matchers::body_partial_json(
                json!({"input": {"tenants": [tenant]}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .with_priority(1)
            .mount(&fixture.opa_mock)
            .await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/user_permissions"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"result": {"permissions": {}}})),
            )
            .mount(&fixture.opa_mock)
            .await;
    }

    #[tokio::test]
    async fn test_resource_search_filters_by_the_tenant_property() {
        let fixture = TestFixture::new().await;
        mock_user_permissions_in_tenant(&fixture, "tenant1", frank_file_permissions_response())
            .await;
        let request = json!({
            "subject": {"type": "user", "id": "frank"},
            "action": {"name": "delete"},
            "resource": {"type": "file", "properties": {"tenant": "tenant1"}}
        });

        let response = fixture.post("/access/v1/search/resource", &request).await;

        response.assert_ok();
        let search_response: ResourceSearchResponse = response.json_as();
        let mut ids = Vec::new();
        for resource in search_response.results {
            ids.push(resource.id.unwrap_or_default());
        }
        assert_eq!(ids, vec!["a2"]);
    }

    #[tokio::test]
    async fn test_resource_search_sends_a_tenant_that_is_not_a_string_as_its_text() {
        let fixture = TestFixture::new().await;
        mock_user_permissions(&fixture, json!({"result": {"permissions": {}}}), 4).await;

        for tenant in [
            json!(42),
            json!(null),
            json!(["tenant1"]),
            json!({"key": "tenant1"}),
        ] {
            let request = json!({
                "subject": {"type": "user", "id": "frank"},
                "action": {"name": "read"},
                "resource": {"type": "file", "properties": {"tenant": tenant}}
            });
            let response = fixture.post("/access/v1/search/resource", &request).await;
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
                json!(["[\"tenant1\"]"]),
                json!(["{\"key\":\"tenant1\"}"]),
            ]
        );
    }

    fn tenant_role_entry(
        tenant: &str,
        attributes: serde_json::Value,
        permissions: &[&str],
    ) -> serde_json::Value {
        json!({
            "permissions": permissions,
            "roles": ["editor"],
            "tenant": {"attributes": attributes, "key": tenant, "type": "__tenant"}
        })
    }

    async fn search_doc_ids(fixture: &TestFixture, action: &str) -> Vec<String> {
        let request = json!({
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": action},
            "resource": {"type": "doc"}
        });
        let response = fixture.post("/access/v1/search/resource", &request).await;
        response.assert_ok();
        let search_response: ResourceSearchResponse = response.json_as();
        let mut ids = Vec::new();
        for resource in search_response.results {
            ids.push(resource.id.unwrap_or_default());
        }
        ids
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

    /// The `input` of every `user_permissions` request OPA received, in order.
    async fn user_permissions_inputs(fixture: &TestFixture) -> Vec<serde_json::Value> {
        let requests = fixture
            .opa_mock
            .received_requests()
            .await
            .unwrap_or_default();
        let mut inputs = Vec::new();
        for request in &requests {
            if request.url.path() == "/v1/data/permit/user_permissions" {
                let body: serde_json::Value = serde_json::from_slice(&request.body)
                    .expect("user_permissions request body is JSON");
                inputs.push(body["input"].clone());
            }
        }
        inputs
    }

    #[tokio::test]
    async fn test_resource_search_never_lists_a_tenant_row_for_another_type() {
        let fixture = TestFixture::new().await;
        let permissions = json!({"result": {"permissions": {
            "__tenant:t1": tenant_role_entry("t1", json!({}), &["__tenant:read"]),
            "doc:d-public": {
                "permissions": ["doc:read"],
                "resource": {"attributes": {"public": true}, "key": "d-public", "type": "doc"},
                "roles": ["viewer"],
                "tenant": {"attributes": {}, "key": "t1", "type": "__tenant"}
            }
        }}});
        mock_user_permissions(&fixture, permissions, 1).await;

        assert_eq!(search_doc_ids(&fixture, "read").await, vec!["d-public"]);
    }

    /// A doc search for `read` whose OPA answer is one `__tenant:t1` entry with `roles` that
    /// carries `doc:read`.
    async fn assert_tenant_entry_lists_no_docs_and_queries_nothing(roles: &[&str]) {
        let fixture = TestFixture::new().await;
        let permissions = json!({"result": {"permissions": {"__tenant:t1": {
            "permissions": ["doc:read", "doc:write"],
            "roles": roles,
            "tenant": {"attributes": {}, "key": "t1", "type": "__tenant"}
        }}}});
        mock_user_permissions(&fixture, permissions, 1).await;
        mock_no_ad_hoc_query(&fixture).await;

        assert_eq!(search_doc_ids(&fixture, "read").await, Vec::<String>::new());
        fixture.opa_mock.verify().await;
    }

    // Tenant expansion removed per review.
    #[tokio::test]
    async fn test_resource_search_tenant_entry_without_roles_lists_no_instances_and_queries_nothing(
    ) {
        assert_tenant_entry_lists_no_docs_and_queries_nothing(&[]).await;
    }

    #[tokio::test]
    async fn test_resource_search_tenant_entry_with_roles_lists_no_instances_and_queries_nothing() {
        assert_tenant_entry_lists_no_docs_and_queries_nothing(&["editor"]).await;
    }

    #[tokio::test]
    async fn test_resource_search_asks_opa_only_for_the_requested_type() {
        let fixture = TestFixture::new().await;
        mock_user_permissions(&fixture, json!({"result": {"permissions": {}}}), 1).await;

        search_doc_ids(&fixture, "read").await;

        let inputs = user_permissions_inputs(&fixture).await;
        assert_eq!(inputs.len(), 1);
        assert_eq!(inputs[0]["resource_types"], json!(["doc"]));
    }

    /// `user_permissions` as OPA returns it with `enable_abac_user_permissions` for user-1: ABAC
    /// rules grant `delete` on Document:doc-1 and on Document:doc:3, whose key has a `:` (entries
    /// with no `resource`), and a ReBAC role grants `delete` on Document:doc-2. OPA returns the
    /// ABAC entries whatever the tenant filter is.
    fn abac_permissions_response() -> serde_json::Value {
        json!({
            "result": {
                "permissions": {
                    "Document:doc-1": {
                        "permissions": ["Document:delete"],
                        "roles": [],
                        "tenant": {"attributes": {}, "key": "default"}
                    },
                    "Document:doc-2": {
                        "permissions": ["Document:delete", "Document:read"],
                        "resource": {"attributes": {"cost": 0}, "key": "doc-2", "type": "Document"},
                        "roles": ["owner"],
                        "tenant": {"attributes": {}, "key": "default", "type": "__tenant"}
                    },
                    "Document:doc:3": {
                        "permissions": ["Document:delete"],
                        "roles": [],
                        "tenant": {"attributes": {}, "key": "default"}
                    }
                }
            }
        })
    }

    async fn search_documents(fixture: &TestFixture, tenant: Option<&str>) -> Vec<AuthZenResource> {
        let mut request = json!({
            "subject": {"type": "user", "id": "user-1"},
            "action": {"name": "delete"},
            "resource": {"type": "Document"},
            "context": {"enable_abac_user_permissions": true}
        });
        if let Some(tenant) = tenant {
            request["resource"]["properties"] = json!({"tenant": tenant});
        }
        let response = fixture.post("/access/v1/search/resource", &request).await;
        response.assert_ok();
        let search_response: ResourceSearchResponse = response.json_as();
        search_response.results
    }

    #[tokio::test]
    async fn test_resource_search_returns_resources_granted_by_abac_rules() {
        let fixture = TestFixture::new().await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/user_permissions"))
            .and(matchers::body_partial_json(
                json!({"input": {"context": {"enable_abac_user_permissions": true}}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(abac_permissions_response()))
            .expect(1)
            .mount(&fixture.opa_mock)
            .await;

        let cost_zero = HashMap::from([("cost".to_string(), json!(0))]);
        assert_eq!(
            search_documents(&fixture, None).await,
            vec![
                AuthZenResource {
                    r#type: "Document".to_string(),
                    id: Some("doc-1".to_string()),
                    properties: None,
                },
                AuthZenResource {
                    r#type: "Document".to_string(),
                    id: Some("doc-2".to_string()),
                    properties: Some(cost_zero),
                },
                AuthZenResource {
                    r#type: "Document".to_string(),
                    id: Some("doc:3".to_string()),
                    properties: None,
                },
            ]
        );
    }

    #[tokio::test]
    async fn test_resource_search_applies_the_tenant_property_to_abac_grants() {
        let fixture = TestFixture::new().await;
        // For tenant "other", OPA filters out the ReBAC entry but still returns the ABAC ones,
        // and an entry with no tenant is in no tenant.
        let mut abac_only = abac_permissions_response();
        if let Some(permissions) = abac_only["result"]["permissions"].as_object_mut() {
            permissions.remove("Document:doc-2");
            permissions.insert(
                "Document:doc-4".to_string(),
                json!({"permissions": ["Document:delete"], "roles": []}),
            );
        }
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/user_permissions"))
            .and(matchers::body_partial_json(
                json!({"input": {"tenants": ["other"]}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(abac_only))
            .with_priority(1)
            .expect(1)
            .mount(&fixture.opa_mock)
            .await;
        mock_user_permissions(&fixture, abac_permissions_response(), 1).await;

        assert_eq!(search_documents(&fixture, Some("other")).await, Vec::new());
        let mut ids = Vec::new();
        for resource in search_documents(&fixture, Some("default")).await {
            ids.push(resource.id.unwrap_or_default());
        }
        assert_eq!(ids, vec!["doc-1", "doc-2", "doc:3"]);
    }

    /// `user_permissions` as OPA returns it for a `__tenant` search by frank, who holds a
    /// tenant-level role in t2, acme and beta, and a role on doc:d1 in t9. None of the tenant
    /// roles grants `read` on `__tenant`.
    fn frank_tenant_permissions_response() -> serde_json::Value {
        json!({
            "result": {
                "permissions": {
                    "__tenant:t2": tenant_role_entry("t2", json!({"plan": "pro"}), &["doc:read"]),
                    "__tenant:acme": tenant_role_entry("acme", json!({"region": "eu"}), &["doc:write"]),
                    "__tenant:beta": tenant_role_entry("beta", json!({}), &[]),
                    "doc:d1": {
                        "permissions": ["doc:read", "__tenant:read"],
                        "resource": {"attributes": {}, "key": "d1", "type": "doc"},
                        "roles": ["viewer"],
                        "tenant": {"attributes": {}, "key": "t9", "type": "__tenant"}
                    }
                }
            }
        })
    }

    async fn search_tenants(
        fixture: &TestFixture,
        action: &str,
        tenant: Option<&str>,
    ) -> Vec<AuthZenResource> {
        let mut request = json!({
            "subject": {"type": "user", "id": "frank"},
            "action": {"name": action},
            "resource": {"type": "__tenant"}
        });
        if let Some(tenant) = tenant {
            request["resource"]["properties"] = json!({"tenant": tenant});
        }
        let response = fixture.post("/access/v1/search/resource", &request).await;
        response.assert_ok();
        let search_response: ResourceSearchResponse = response.json_as();
        search_response.results
    }

    fn tenant_result(
        tenant: &str,
        properties: Option<HashMap<String, serde_json::Value>>,
    ) -> AuthZenResource {
        AuthZenResource {
            r#type: "__tenant".to_string(),
            id: Some(tenant.to_string()),
            properties,
        }
    }

    #[tokio::test]
    async fn test_resource_search_for_tenants_returns_the_subjects_tenants_sorted() {
        let fixture = TestFixture::new().await;
        mock_user_permissions(&fixture, frank_tenant_permissions_response(), 1).await;

        let region_eu = HashMap::from([("region".to_string(), json!("eu"))]);
        let plan_pro = HashMap::from([("plan".to_string(), json!("pro"))]);
        assert_eq!(
            search_tenants(&fixture, "read", None).await,
            vec![
                tenant_result("acme", Some(region_eu)),
                tenant_result("beta", None),
                tenant_result("t2", Some(plan_pro)),
            ]
        );
    }

    #[tokio::test]
    async fn test_resource_search_for_tenants_applies_the_tenant_property() {
        let fixture = TestFixture::new().await;
        mock_user_permissions(&fixture, frank_tenant_permissions_response(), 1).await;

        let region_eu = HashMap::from([("region".to_string(), json!("eu"))]);
        assert_eq!(
            search_tenants(&fixture, "read", Some("acme")).await,
            vec![tenant_result("acme", Some(region_eu))]
        );
    }

    #[tokio::test]
    async fn test_resource_search_for_tenants_leaves_out_empty_attributes() {
        let fixture = TestFixture::new().await;
        mock_user_permissions(&fixture, frank_tenant_permissions_response(), 1).await;

        let results = search_tenants(&fixture, "read", Some("beta")).await;

        assert_eq!(results, vec![tenant_result("beta", None)]);
    }

    #[tokio::test]
    async fn test_resource_search_for_tenants_takes_the_key_from_the_entry_tenant() {
        let fixture = TestFixture::new().await;
        // The entry's `tenant` is the source of the result, not the OPA key. Of two entries for
        // one tenant, the first by OPA key supplies the properties.
        let permissions = json!({
            "result": {
                "permissions": {
                    "__tenant:row-2": tenant_role_entry("acme", json!({"copy": "b"}), &[]),
                    "__tenant:row-1": tenant_role_entry("acme", json!({"copy": "a"}), &[])
                }
            }
        });
        mock_user_permissions(&fixture, permissions, 1).await;

        let copy_a = HashMap::from([("copy".to_string(), json!("a"))]);
        assert_eq!(
            search_tenants(&fixture, "read", None).await,
            vec![tenant_result("acme", Some(copy_a))]
        );
    }

    #[tokio::test]
    async fn test_resource_search_for_tenants_asks_opa_for_tenants_once() {
        let fixture = TestFixture::new().await;
        mock_user_permissions(&fixture, frank_tenant_permissions_response(), 1).await;

        search_tenants(&fixture, "read", None).await;

        let mut resource_types = Vec::new();
        for input in user_permissions_inputs(&fixture).await {
            resource_types.push(input["resource_types"].clone());
        }
        assert_eq!(resource_types, vec![json!(["__tenant"])]);
    }

    #[tokio::test]
    async fn test_resource_search_for_tenants_skips_and_counts_entries_without_a_tenant_key() {
        let fixture = TestFixture::new().await;
        let permissions = json!({
            "result": {
                "permissions": {
                    "__tenant:": {"permissions": [], "roles": ["viewer"]},
                    "__tenant:row-1": tenant_role_entry("", json!({"plan": "pro"}), &[]),
                    "__tenant:t1": tenant_role_entry("t1", json!({}), &[])
                }
            }
        });
        mock_user_permissions(&fixture, permissions, 1).await;
        let logs = LogCapture::start();

        assert_eq!(
            search_tenants(&fixture, "read", None).await,
            vec![tenant_result("t1", None)]
        );
        let mut warnings = Vec::new();
        for line in logs.lines() {
            if line.starts_with("WARN") {
                warnings.push(line);
            }
        }
        assert_eq!(
            warnings,
            vec![
                "WARN Ignoring 2 user_permissions entr(ies) from OPA that have no resource and a \
                 key that is not <resource type>:<resource key>, or no tenant key"
            ]
        );
    }
}
