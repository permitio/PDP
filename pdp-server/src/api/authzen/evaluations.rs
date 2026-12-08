use crate::api::authzen::errors::AuthZenError;
use crate::api::authzen::evaluation::AccessEvaluationRequest;
use crate::api::authzen::schema::{AuthZenAction, AuthZenResource, AuthZenSubject};
use crate::opa_client::allowed::{AllowedQuery, AllowedResult};
use crate::opa_client::allowed_bulk::query_allowed_bulk;
use crate::openapi::AUTHZEN_TAG;
use crate::state::AppState;
use axum::{
    extract::{Json, State},
    response::{IntoResponse, Response},
};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;
use utoipa::ToSchema;

/// AuthZen Evaluations Request - for batch evaluation of multiple access requests
#[derive(Debug, Serialize, Deserialize, ToSchema, Clone, PartialEq)]
pub struct AccessEvaluationsRequest {
    /// Subject (user) making the request - used as default for all evaluations
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<AuthZenSubject>,

    /// Resource being accessed - used as default for all evaluations
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<AuthZenResource>,

    /// Action being performed - used as default for all evaluations
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<AuthZenAction>,

    /// Context for the evaluation - used as default for all evaluations
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<HashMap<String, serde_json::Value>>,

    /// List of individual evaluations to perform
    pub evaluations: Vec<IndividualEvaluation>,

    /// Options for controlling evaluation behavior
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub options: Option<HashMap<String, serde_json::Value>>,
}

/// Individual evaluation in a batch request
#[derive(Debug, Serialize, Deserialize, ToSchema, Clone, PartialEq)]
pub struct IndividualEvaluation {
    /// Subject (user) making the request - overrides the default
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<AuthZenSubject>,

    /// Resource being accessed - overrides the default
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<AuthZenResource>,

    /// Action being performed - overrides the default
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<AuthZenAction>,

    /// Context for the evaluation - overrides the default
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<HashMap<String, serde_json::Value>>,
}

/// AuthZen Evaluations Response - contains decisions for all requests
#[derive(Debug, Serialize, Deserialize, ToSchema, Clone, PartialEq)]
pub struct AccessEvaluationsResponse {
    /// List of evaluation results
    pub evaluations: Vec<EvaluationResult>,
}

/// Individual evaluation result
#[derive(Debug, Serialize, Deserialize, ToSchema, Clone, PartialEq)]
pub struct EvaluationResult {
    /// The decision whether to allow or deny the action
    pub decision: bool,

    /// Optional additional context
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<HashMap<String, serde_json::Value>>,
}

// Convert an IndividualEvaluation to AllowedQuery, using defaults when needed
// Returns Ok with the query, or Err with a list of missing field names
fn convert_to_allowed_query(
    evaluation: &IndividualEvaluation,
    defaults: &AccessEvaluationsRequest,
) -> Result<AllowedQuery, Vec<&'static str>> {
    // Each field comes from the evaluation, or from the request-level default
    let subject = evaluation.subject.as_ref().or(defaults.subject.as_ref());
    let resource = evaluation.resource.as_ref().or(defaults.resource.as_ref());
    let action = evaluation.action.as_ref().or(defaults.action.as_ref());

    // Merge context from evaluation and default
    let mut context = defaults.context.clone().unwrap_or_default();
    if let Some(eval_context) = &evaluation.context {
        context.extend(eval_context.clone());
    }

    // Return error listing every missing required field
    let (Some(subject), Some(resource), Some(action)) = (subject, resource, action) else {
        let mut missing_fields = Vec::new();
        if subject.is_none() {
            missing_fields.push("subject");
        }
        if resource.is_none() {
            missing_fields.push("resource");
        }
        if action.is_none() {
            missing_fields.push("action");
        }
        return Err(missing_fields);
    };

    // Create a complete AccessEvaluationRequest
    let req = AccessEvaluationRequest {
        subject: subject.clone(),
        resource: resource.clone(),
        action: action.clone(),
        context: Some(context),
    };

    // Convert to AllowedQuery
    Ok(AllowedQuery::from(req))
}

// Implement From trait for converting AllowedResult to EvaluationResult
impl From<AllowedResult> for EvaluationResult {
    fn from(allowed_result: AllowedResult) -> Self {
        let mut context: Option<HashMap<String, serde_json::Value>> = None;

        if let Some(debug) = allowed_result.debug {
            context = Some(debug);
        } else if let Some(query) = allowed_result.query {
            context = Some(query);
        }

        EvaluationResult {
            decision: allowed_result.allow,
            context,
        }
    }
}

#[utoipa::path(
    post,
    path = "/access/v1/evaluations",
    tag = AUTHZEN_TAG,
    request_body = AccessEvaluationsRequest,
    params(
        ("Authorization" = String, Header, description = "Authorization header"),
        ("X-Request-ID" = String, Header, description = "Request Identifier"),
    ),
    responses(
        (status = 200, description = "Access evaluations completed successfully", body = AccessEvaluationsResponse),
        (status = 400, description = "Bad Request", body = String),
        (status = 401, description = "Unauthorized", body = String),
        (status = 403, description = "Forbidden", body = String),
        (status = 500, description = "Internal server error", body = String)
    )
)]
pub async fn access_evaluations_handler(
    State(state): State<AppState>,
    Json(request): Json<AccessEvaluationsRequest>,
) -> Response {
    // Handle the case with no evaluations (backward compatibility)
    if request.evaluations.is_empty() {
        let authzen_error = AuthZenError::invalid_request("No evaluations provided");
        return authzen_error.into_response();
    }

    // Convert each evaluation to an AllowedQuery, tracking failures with details
    let mut queries = Vec::with_capacity(request.evaluations.len());
    let mut missing_details = Vec::new();

    for (idx, eval) in request.evaluations.iter().enumerate() {
        match convert_to_allowed_query(eval, &request) {
            Ok(query) => queries.push(query),
            Err(missing_fields) => {
                missing_details.push((idx, eval.clone(), missing_fields));
            }
        }
    }

    // If any conversion failed, return an error with detailed information
    if !missing_details.is_empty() {
        let mut error_msg = String::from("Invalid evaluations request:\n");

        for (idx, eval, missing) in missing_details {
            let eval_json = serde_json::to_string_pretty(&eval)
                .unwrap_or_else(|_| "Unable to serialize".to_string());
            let _ = write!(
                error_msg,
                "- Evaluation at position {}: Missing required fields: {}\n  Provided evaluation: {}\n",
                idx,
                missing.join(", "),
                eval_json
            );
        }

        error_msg.push_str("\nPlease provide all required fields (subject, resource, action) either in individual evaluations or at the request level.");
        log::warn!("{error_msg}");
        let authzen_error = AuthZenError::invalid_request(&error_msg);
        return authzen_error.into_response();
    }

    // Send bulk request to OPA
    match query_allowed_bulk(&state, &queries).await {
        Ok(bulk_result) => {
            // Convert each AllowedResult to an EvaluationResult using Into trait
            let results: Vec<EvaluationResult> =
                bulk_result.allow.into_iter().map(Into::into).collect();

            // Return the response with evaluations wrapper
            let response = AccessEvaluationsResponse {
                evaluations: results,
            };
            (StatusCode::OK, Json(response)).into_response()
        }
        Err(err) => {
            log::error!("Failed to process AuthZen evaluations request: {err:?}");
            let authzen_error = AuthZenError::from(err);
            authzen_error.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::TestFixture;
    use serde_json::json;

    fn evaluations_request(request: &serde_json::Value) -> AccessEvaluationsRequest {
        serde_json::from_value(request.clone()).unwrap()
    }

    #[test]
    fn test_convert_prefers_the_evaluations_fields_over_the_defaults() {
        let request = evaluations_request(&json!({
            "subject": {"type": "user", "id": "default-user"},
            "resource": {"type": "default-type"},
            "action": {"name": "default-action"},
            "evaluations": [
                {"subject": {"type": "user", "id": "alice"}, "action": {"name": "write"}}
            ]
        }));

        let query = convert_to_allowed_query(&request.evaluations[0], &request).unwrap();

        assert_eq!(query.user.key, "alice");
        assert_eq!(query.resource.r#type, "default-type");
        assert_eq!(query.action, "write");
    }

    #[test]
    fn test_convert_lists_every_missing_field_in_order() {
        let request = evaluations_request(&json!({
            "evaluations": [{}, {"resource": {"type": "document"}}]
        }));

        assert_eq!(
            convert_to_allowed_query(&request.evaluations[0], &request).err(),
            Some(vec!["subject", "resource", "action"])
        );
        assert_eq!(
            convert_to_allowed_query(&request.evaluations[1], &request).err(),
            Some(vec!["subject", "action"])
        );
    }

    #[tokio::test]
    async fn test_access_evaluations_multiple_requests() {
        // Setup test fixture
        let fixture = TestFixture::new().await;

        // Test AuthZen request with multiple evaluations
        let test_request = json!({
            "subject": {
                "type": "user",
                "id": "alice@example.com"
            },
            "evaluations": [
                {
                    "action": {
                        "name": "can_read"
                    },
                    "resource": {
                        "type": "document",
                        "id": "doc1"
                    }
                },
                {
                    "action": {
                        "name": "can_write"
                    },
                    "resource": {
                        "type": "document",
                        "id": "doc1"
                    }
                }
            ]
        });

        // Mock OPA response
        fixture
            .add_opa_mock(
                http::Method::POST,
                "/v1/data/permit/bulk",
                json!({
                    "result": {
                        "allow": [
                            {
                                "allow": true,
                                "debug": {"reason": "User has read permission"}
                            },
                            {
                                "allow": false,
                                "debug": {"reason": "User lacks write permission"}
                            }
                        ]
                    }
                }),
                http::StatusCode::OK,
                1,
            )
            .await;

        // Send the request
        let response = fixture.post("/access/v1/evaluations", &test_request).await;

        // Assert response
        response.assert_ok();
        let eval_response: AccessEvaluationsResponse = response.json_as();

        // Check the evaluation results
        assert_eq!(eval_response.evaluations.len(), 2);
        assert!(eval_response.evaluations[0].decision);
        assert!(!eval_response.evaluations[1].decision);
    }

    #[tokio::test]
    async fn test_access_evaluations_with_defaults_override() {
        // Setup test fixture
        let fixture = TestFixture::new().await;

        // Test with defaults and one override
        let test_request = json!({
            "subject": {
                "type": "user",
                "id": "alice@example.com"
            },
            "action": {
                "name": "can_read"
            },
            "context": {
                "time": "2023-09-15T14:30:00Z"
            },
            "evaluations": [
                {
                    "resource": {
                        "type": "document",
                        "id": "doc1"
                    }
                },
                {
                    "resource": {
                        "type": "document",
                        "id": "doc2"
                    },
                    "action": {
                        "name": "can_write"
                    }
                }
            ]
        });

        // Mock OPA response
        fixture
            .add_opa_mock(
                http::Method::POST,
                "/v1/data/permit/bulk",
                json!({
                    "result": {
                        "allow": [
                            { "allow": true },
                            { "allow": false }
                        ]
                    }
                }),
                http::StatusCode::OK,
                1,
            )
            .await;

        // Send the request
        let response = fixture.post("/access/v1/evaluations", &test_request).await;

        // Assert response
        response.assert_ok();
        let eval_response: AccessEvaluationsResponse = response.json_as();

        // Check the evaluation results
        assert_eq!(eval_response.evaluations.len(), 2);
        assert!(eval_response.evaluations[0].decision);
        assert!(!eval_response.evaluations[1].decision);
    }

    #[tokio::test]
    async fn test_access_evaluations_missing_required_fields() {
        // Setup test fixture
        let fixture = TestFixture::new().await;

        // Test with missing required fields
        let test_request = json!({
            "subject": {
                "type": "user",
                "id": "alice@example.com"
            },
            "evaluations": [
                {
                    // Missing resource and action
                }
            ]
        });

        // Send the request
        let response = fixture.post("/access/v1/evaluations", &test_request).await;

        // Assert response is a bad request
        response.assert_status(http::StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn test_access_evaluations_missing_default_subject_id_is_rejected() {
        // A subject without an id must be rejected, never evaluated as the user ""
        let fixture = TestFixture::new().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(0)
            .mount(&fixture.opa_mock)
            .await;

        let response = fixture.post("/access/v1/evaluations", &json!({"subject": {"type": "user"}, "evaluations": [{"resource": {"type": "document", "id": "123"}, "action": {"name": "can_read"}}]})).await;

        response.assert_status(http::StatusCode::UNPROCESSABLE_ENTITY);
        let text = response.text();
        assert!(
            text.contains("subject: missing field `id`"),
            "unexpected error body: {text}"
        );
        fixture.opa_mock.verify().await;
    }

    #[tokio::test]
    async fn test_access_evaluations_missing_item_subject_id_is_rejected() {
        // A subject without an id must be rejected, never evaluated as the user ""
        let fixture = TestFixture::new().await;
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(500))
            .expect(0)
            .mount(&fixture.opa_mock)
            .await;

        let response = fixture.post("/access/v1/evaluations", &json!({"evaluations": [{"subject": {"type": "user"}, "resource": {"type": "document", "id": "123"}, "action": {"name": "can_read"}}]})).await;

        response.assert_status(http::StatusCode::UNPROCESSABLE_ENTITY);
        let text = response.text();
        assert!(
            text.contains("evaluations[0].subject: missing field `id`"),
            "unexpected error body: {text}"
        );
        fixture.opa_mock.verify().await;
    }
}
