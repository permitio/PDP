use super::checkers::{
    check_cache_health, check_horizon_health, check_opa_health, run_health_check,
};
use super::models::{
    ComponentHealth, ComponentStatus, HealthQuery, HealthResponse, HealthStatusType,
};
use crate::openapi::HEALTH_TAG;
use crate::state::AppState;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::get,
    Router,
};
use log::{debug, info};

/// Check the health of all components
async fn check_all_health(state: &AppState, check_cache: bool) -> HealthResponse {
    let horizon_handle = tokio::spawn(run_health_check(
        "Horizon",
        check_horizon_health,
        state.clone(),
    ));
    let opa_handle = tokio::spawn(run_health_check("OPA", check_opa_health, state.clone()));

    let cache_handle_opt = if check_cache {
        Some(tokio::spawn(run_health_check(
            "Cache",
            check_cache_health,
            state.clone(),
        )))
    } else {
        None
    };

    let horizon_status = horizon_handle.await.unwrap_or_else(|e| {
        log::error!("Horizon check task panicked: {e:?}");
        ComponentStatus {
            status: HealthStatusType::Error,
            error: Some("Horizon check task failed".to_string()),
            details: None,
        }
    });

    let opa_status = opa_handle.await.unwrap_or_else(|e| {
        log::error!("OPA check task panicked: {e:?}");
        ComponentStatus {
            status: HealthStatusType::Error,
            error: Some("OPA check task failed".to_string()),
            details: None,
        }
    });

    let cache_status = if let Some(cache_handle) = cache_handle_opt {
        Some(cache_handle.await.unwrap_or_else(|e| {
            log::error!("Cache check task panicked: {e:?}");
            ComponentStatus {
                status: HealthStatusType::Error,
                error: Some("Cache check task failed".to_string()),
                details: None,
            }
        }))
    } else {
        None
    };

    // Determine overall status
    let components = ComponentHealth {
        horizon: horizon_status,
        opa: opa_status,
        cache: cache_status,
    };

    let all_healthy = components.horizon.status == HealthStatusType::Ok
        && components.opa.status == HealthStatusType::Ok
        && components
            .cache
            .as_ref()
            .is_none_or(|c| c.status == HealthStatusType::Ok);

    if all_healthy {
        debug!("Health check passed for all components");
    } else {
        let mut issues = Vec::new();

        if components.horizon.status != HealthStatusType::Ok {
            issues.push(format!(
                "horizon: {}",
                components
                    .horizon
                    .error
                    .as_deref()
                    .unwrap_or("unknown error")
            ));
        }

        if components.opa.status != HealthStatusType::Ok {
            issues.push(format!(
                "opa: {}",
                components.opa.error.as_deref().unwrap_or("unknown error")
            ));
        }

        if let Some(cache) = &components.cache {
            if cache.status != HealthStatusType::Ok {
                issues.push(format!(
                    "cache: {}",
                    cache.error.as_deref().unwrap_or("unknown error")
                ));
            }
        }

        info!("Health check failed: {}", issues.join(", "));
    }
    HealthResponse {
        status: if all_healthy {
            HealthStatusType::Ok
        } else {
            HealthStatusType::Error
        },
        components,
        status_code: if all_healthy {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
    }
}

/// Health check handler - used for all health check endpoints
#[utoipa::path(
    get,
    path = "/health",
    tag = HEALTH_TAG,
    params(
        HealthQuery
    ),
    responses(
        (status = 200, description = "Service is healthy", body = HealthResponse),
        (status = 503, description = "Service is not healthy", body = HealthResponse)
    )
)]
async fn health_check(
    State(state): State<AppState>,
    Query(params): Query<HealthQuery>,
) -> impl IntoResponse {
    check_all_health(&state, params.check_cache).await
}

/// Ready check handler - alias to health check
#[utoipa::path(
    get,
    path = "/ready",
    tag = HEALTH_TAG,
    params(
        HealthQuery
    ),
    responses(
        (status = 200, description = "Service is ready", body = HealthResponse),
        (status = 503, description = "Service is not ready", body = HealthResponse)
    )
)]
async fn ready_check(
    State(state): State<AppState>,
    Query(params): Query<HealthQuery>,
) -> impl IntoResponse {
    check_all_health(&state, params.check_cache).await
}

/// Healthy check handler - alias to health check
#[utoipa::path(
    get,
    path = "/healthy",
    tag = HEALTH_TAG,
    params(
        HealthQuery
    ),
    responses(
        (status = 200, description = "Service is healthy", body = HealthResponse),
        (status = 503, description = "Service is not healthy", body = HealthResponse)
    )
)]
async fn healthy_check(
    State(state): State<AppState>,
    Query(params): Query<HealthQuery>,
) -> impl IntoResponse {
    check_all_health(&state, params.check_cache).await
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health", get(health_check))
        .route("/ready", get(ready_check))
        .route("/healthy", get(healthy_check))
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::api_key::{ApiKeySource, NO_KEY_YET};
    use crate::test_utils::TestFixture;
    use log::LevelFilter;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn setup_healthy_mocks() -> (MockServer, MockServer) {
        let horizon_mock = MockServer::start().await;
        let opa_mock = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/healthy"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&horizon_mock)
            .await;

        Mock::given(method("GET"))
            .and(path("/health"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&opa_mock)
            .await;

        (horizon_mock, opa_mock)
    }

    async fn setup_unhealthy_horizon_mock() -> (MockServer, MockServer) {
        let horizon_mock = MockServer::start().await;
        let opa_mock = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/healthy"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&horizon_mock)
            .await;

        Mock::given(method("GET"))
            .and(path("/health"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&opa_mock)
            .await;

        (horizon_mock, opa_mock)
    }

    #[tokio::test]
    async fn test_health_endpoint() {
        TestFixture::setup_logger(LevelFilter::Info);
        let (horizon_mock, opa_mock) = setup_healthy_mocks().await;
        let config = crate::config::PDPConfig::for_test_with_mocks(&horizon_mock, &opa_mock);
        let fixture = TestFixture::with_config(config, opa_mock, horizon_mock);
        let response = fixture.get("/health").await;
        response.assert_ok();
        let json_response = response.json();
        assert_eq!(json_response["status"].as_str().unwrap(), "ok");
        assert_eq!(
            json_response["components"]["horizon"]["status"]
                .as_str()
                .unwrap(),
            "ok"
        );
        assert_eq!(
            json_response["components"]["opa"]["status"]
                .as_str()
                .unwrap(),
            "ok"
        );
    }

    #[tokio::test]
    async fn test_opa_health_check_presents_the_key() {
        TestFixture::setup_logger(LevelFilter::Info);
        let horizon_mock = MockServer::start().await;
        let opa_mock = MockServer::start().await;
        let config = crate::config::PDPConfig::for_test_with_mocks(&horizon_mock, &opa_mock);
        let fixture = TestFixture::with_config(config, opa_mock, horizon_mock);
        Mock::given(method("GET"))
            .and(path("/healthy"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&fixture.horizon_mock)
            .await;
        Mock::given(method("GET"))
            .and(path("/health"))
            .and(header("Authorization", fixture.auth_header()))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&fixture.opa_mock)
            .await;

        fixture.get("/health").await.assert_ok();

        fixture.opa_mock.verify().await;
    }

    /// Health is served before the PDP has a key; OPA is not ready, since nothing can query it
    /// yet, and no request goes to it.
    #[tokio::test]
    async fn test_health_without_a_key_reports_opa_not_ready() {
        TestFixture::setup_logger(LevelFilter::Info);
        let (horizon_mock, opa_mock) = setup_healthy_mocks().await;
        let mut config = crate::config::PDPConfig::for_test_with_mocks(&horizon_mock, &opa_mock);
        config.api_key = ApiKeySource::Horizon;
        let fixture = TestFixture::with_config(config, opa_mock, horizon_mock);

        let response = fixture.get("/health").await;

        response.assert_status(StatusCode::SERVICE_UNAVAILABLE);
        let json_response = response.json();
        assert_eq!(json_response["components"]["horizon"]["status"], "ok");
        assert_eq!(json_response["components"]["opa"]["status"], "error");
        assert_eq!(json_response["components"]["opa"]["error"], NO_KEY_YET);
        let opa_requests = fixture.opa_mock.received_requests().await.unwrap();
        assert!(opa_requests.is_empty(), "{opa_requests:?}");
        let horizon_requests = fixture.horizon_mock.received_requests().await.unwrap();
        assert!(horizon_requests
            .iter()
            .all(|request| !request.headers.contains_key("Authorization")));
    }

    /// While horizon keeps failing to start and the watchdog waits between restarts, the PDP
    /// stays up and every health route answers 503: liveness (/health) and readiness (/healthy)
    /// as the chart probes them, and /ready. Without a key of its own the PDP also reports OPA
    /// not ready, as it does whenever horizon has not handed one over.
    #[tokio::test]
    async fn test_health_answers_503_while_horizon_restarts_back_off() {
        TestFixture::setup_logger(LevelFilter::Info);
        let mut config = crate::config::PDPConfig::default();
        // Exits at once, as horizon does when the control plane rejects its key
        config.horizon.python_path = "false".to_string();
        config.horizon.startup_delay = 0;
        config.horizon.health_check_interval = 1;
        config.horizon.health_check_timeout = 1;
        config.horizon.restart_interval = 1;
        config.horizon.max_restart_interval = 60;
        // The defaults: the threshold for reporting failed checks does not delay reporting a
        // horizon that is not running
        config.horizon.health_check_failure_threshold = 12;
        config.horizon.health_check_unhealthy_threshold = 3;
        let watchdog = Arc::new(AppState::setup_horizon_watchdog(&config, None));
        let deadline = Instant::now() + Duration::from_secs(10);
        while watchdog.consecutive_failures() < 2 {
            assert!(Instant::now() < deadline, "horizon did not fail twice");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        for api_key in [
            ApiKeySource::from_env_value("test-api-key").unwrap(),
            ApiKeySource::Horizon,
        ] {
            // Nothing serves horizon's routes while it is down
            let horizon_mock = MockServer::start().await;
            let opa_mock = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/health"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&opa_mock)
                .await;
            let mut config =
                crate::config::PDPConfig::for_test_with_mocks(&horizon_mock, &opa_mock);
            config.api_key = api_key.clone();
            let mut fixture = TestFixture::with_config(config, opa_mock, horizon_mock);
            fixture.state.watchdog = Some(Arc::clone(&watchdog));
            fixture.app = crate::create_app(fixture.state.clone());
            // A label, not the source's Debug output, which carries the key
            let (label, opa_status, opa_error) = match api_key {
                ApiKeySource::Env(_) => ("env key", "ok", serde_json::Value::Null),
                ApiKeySource::Horizon => ("horizon key", "error", serde_json::json!(NO_KEY_YET)),
            };

            for route in ["/health", "/healthy", "/ready"] {
                let response = fixture.get(route).await;

                response.assert_status(StatusCode::SERVICE_UNAVAILABLE);
                let json = response.json();
                let horizon = &json["components"]["horizon"];
                assert_eq!(horizon["status"], "error", "{route} {label}");
                assert_eq!(
                    horizon["details"]["watchdog"]["status"], "error",
                    "{route} {label}"
                );
                let opa = &json["components"]["opa"];
                assert_eq!(opa["status"], opa_status, "{route} {label}");
                assert_eq!(opa["error"], opa_error, "{route} {label}");
            }
        }
    }

    #[tokio::test]
    async fn test_ready_endpoint() {
        TestFixture::setup_logger(LevelFilter::Info);
        let (horizon_mock, opa_mock) = setup_healthy_mocks().await;
        let config = crate::config::PDPConfig::for_test_with_mocks(&horizon_mock, &opa_mock);
        let fixture = TestFixture::with_config(config, opa_mock, horizon_mock);
        let response = fixture.get("/ready").await;
        response.assert_ok();
        let json_response = response.json();
        assert_eq!(json_response["status"].as_str().unwrap(), "ok");
    }

    #[tokio::test]
    async fn test_healthy_endpoint() {
        TestFixture::setup_logger(LevelFilter::Info);
        let (horizon_mock, opa_mock) = setup_healthy_mocks().await;
        let config = crate::config::PDPConfig::for_test_with_mocks(&horizon_mock, &opa_mock);
        let fixture = TestFixture::with_config(config, opa_mock, horizon_mock);
        let response = fixture.get("/healthy").await;
        response.assert_ok();
        let json_response = response.json();
        assert_eq!(json_response["status"].as_str().unwrap(), "ok");
    }

    #[tokio::test]
    async fn test_health_with_cache_check() {
        TestFixture::setup_logger(LevelFilter::Info);
        let (horizon_mock, opa_mock) = setup_healthy_mocks().await;
        let config = crate::config::PDPConfig::for_test_with_mocks(&horizon_mock, &opa_mock);
        let fixture = TestFixture::with_config(config, opa_mock, horizon_mock);
        let response = fixture.get("/health?check_cache=true").await;
        response.assert_ok();
        let json_response = response.json();
        assert_eq!(json_response["status"].as_str().unwrap(), "ok");
        assert!(json_response["components"]
            .as_object()
            .unwrap()
            .contains_key("cache"));
        assert_eq!(
            json_response["components"]["cache"]["status"]
                .as_str()
                .unwrap(),
            "ok"
        );
    }

    #[tokio::test]
    async fn test_cache_health_reports_the_redis_circuit_breaker() {
        use crate::cache::fake_redis::{FakeRedis, Mode};
        use crate::cache::{redis::RedisCache, Cache};

        TestFixture::setup_logger(LevelFilter::Info);
        let (horizon_mock, opa_mock) = setup_healthy_mocks().await;
        let config = crate::config::PDPConfig::for_test_with_mocks(&horizon_mock, &opa_mock);
        let redis = FakeRedis::start().await;
        let cache = Cache::Redis(RedisCache::new(&redis.url(), 60).await.unwrap());
        let fixture = TestFixture::with_config(config, opa_mock, horizon_mock).with_cache(cache);

        let response = fixture.get("/health?check_cache=true").await;
        response.assert_ok();
        let cache = &response.json()["components"]["cache"];
        assert_eq!(cache["status"], "ok");
        assert_eq!(cache["details"]["circuit_breaker"], "closed");

        redis.set_mode(Mode::Paused);
        let response = fixture.get("/health?check_cache=true").await;
        assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
        let cache = &response.json()["components"]["cache"];
        assert_eq!(cache["status"], "error");
        assert_eq!(cache["details"]["circuit_breaker"], "open");
    }

    #[tokio::test]
    async fn test_unhealthy_horizon() {
        TestFixture::setup_logger(LevelFilter::Info);
        let (horizon_mock, opa_mock) = setup_unhealthy_horizon_mock().await;
        let config = crate::config::PDPConfig::for_test_with_mocks(&horizon_mock, &opa_mock);
        let fixture = TestFixture::with_config(config, opa_mock, horizon_mock);
        let response = fixture.get("/health").await;
        assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
        let json_response = response.json();
        assert_eq!(json_response["status"].as_str().unwrap(), "error");
        assert_eq!(
            json_response["components"]["horizon"]["status"]
                .as_str()
                .unwrap(),
            "error"
        );
        assert_eq!(
            json_response["components"]["opa"]["status"]
                .as_str()
                .unwrap(),
            "ok"
        );
    }

    #[tokio::test]
    async fn test_unhealthy_horizon_with_cache_check() {
        TestFixture::setup_logger(LevelFilter::Info);
        let (horizon_mock, opa_mock) = setup_unhealthy_horizon_mock().await;
        let config = crate::config::PDPConfig::for_test_with_mocks(&horizon_mock, &opa_mock);
        let fixture = TestFixture::with_config(config, opa_mock, horizon_mock);
        let response = fixture.get("/health?check_cache=true").await;
        assert_eq!(response.status, StatusCode::SERVICE_UNAVAILABLE);
        let json_response = response.json();
        assert_eq!(json_response["status"].as_str().unwrap(), "error");
        assert!(json_response["components"]
            .as_object()
            .unwrap()
            .contains_key("cache"));
        assert_eq!(
            json_response["components"]["cache"]["status"]
                .as_str()
                .unwrap(),
            "ok"
        );
        assert_eq!(
            json_response["components"]["horizon"]["status"]
                .as_str()
                .unwrap(),
            "error"
        );
    }

    #[tokio::test]
    async fn test_health_check_concurrency_and_timeout() {
        TestFixture::setup_logger(LevelFilter::Info);
        let horizon_mock = MockServer::start().await;
        let opa_mock = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/healthy"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(1)))
            .mount(&horizon_mock)
            .await;

        Mock::given(method("GET"))
            .and(path("/health"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(1)))
            .mount(&opa_mock)
            .await;

        let mut config = crate::config::PDPConfig::for_test_with_mocks(&horizon_mock, &opa_mock);
        config.healthcheck_timeout = 0.5;
        let fixture = TestFixture::with_config(config, opa_mock, horizon_mock);

        let start_time = Instant::now();
        let response_with_cache = fixture.get("/health?check_cache=true").await;
        let duration_with_cache = start_time.elapsed();

        assert_eq!(response_with_cache.status, StatusCode::SERVICE_UNAVAILABLE);
        let json_response_with_cache = response_with_cache.json();
        assert_eq!(
            json_response_with_cache["status"].as_str().unwrap(),
            "error"
        );
        assert_eq!(
            json_response_with_cache["components"]["horizon"]["status"]
                .as_str()
                .unwrap(),
            "error"
        );
        assert!(json_response_with_cache["components"]["horizon"]["error"]
            .as_str()
            .unwrap()
            .contains("timed out"));
        assert_eq!(
            json_response_with_cache["components"]["opa"]["status"]
                .as_str()
                .unwrap(),
            "error"
        );
        assert!(json_response_with_cache["components"]["opa"]["error"]
            .as_str()
            .unwrap()
            .contains("timed out"));
        assert_eq!(
            json_response_with_cache["components"]["cache"]["status"]
                .as_str()
                .unwrap(),
            "ok"
        );

        assert!(
            duration_with_cache < Duration::from_millis(750),
            "Concurrent check took too long: {duration_with_cache:?}"
        );
    }

    #[tokio::test]
    async fn test_health_check_success_timing() {
        TestFixture::setup_logger(LevelFilter::Info);
        let (horizon_mock_success, opa_mock_success) = setup_healthy_mocks().await;

        let mut config =
            crate::config::PDPConfig::for_test_with_mocks(&horizon_mock_success, &opa_mock_success);
        config.healthcheck_timeout = 2.0;
        let fixture_success =
            TestFixture::with_config(config, opa_mock_success, horizon_mock_success);

        let start_time_success = Instant::now();
        let response_success = fixture_success.get("/health?check_cache=true").await;
        let duration_success = start_time_success.elapsed();

        response_success.assert_ok();
        let json_success = response_success.json();
        assert_eq!(json_success["status"].as_str().unwrap(), "ok");
        assert_eq!(
            json_success["components"]["horizon"]["status"]
                .as_str()
                .unwrap(),
            "ok"
        );
        assert_eq!(
            json_success["components"]["opa"]["status"]
                .as_str()
                .unwrap(),
            "ok"
        );
        assert_eq!(
            json_success["components"]["cache"]["status"]
                .as_str()
                .unwrap(),
            "ok"
        );

        assert!(
            duration_success < Duration::from_millis(1500),
            "Concurrent successful check took too long: {duration_success:?}"
        );
    }
}
