use crate::cache::{CacheBackend, CacheError};
use crate::headers::ClientCacheControl;
use crate::opa_client::ForwardingError;
use crate::state::AppState;
use log::{debug, warn};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fmt::Write as _;

#[cfg(test)]
use std::sync::Arc;

// Re-export types for convenience
pub use super::allowed::{AllowedQuery, AllowedResult};
pub use super::allowed_bulk::BulkAuthorizationResult;
pub use super::authorized_users::{AuthorizedUsersQuery, AuthorizedUsersResult};
pub use super::user_permissions::{UserPermissionsQuery, UserPermissionsResult};

/// Logs a failed cache operation, unless it is a Redis outage: the Redis backend's circuit
/// breaker logs those itself, once per state change rather than once per request.
fn log_cache_error(operation: &str, err: &CacheError) {
    match err {
        CacheError::Redis(_) | CacheError::Unavailable => {}
        CacheError::Serialization(_) | CacheError::Deserialization(_) | CacheError::Config(_) => {
            warn!("Cache {operation} failed: {err}");
        }
    }
}

/// Common cache handling logic
async fn handle_cache_get<T: serde::de::DeserializeOwned + Send + Sync>(
    state: &AppState,
    cache_key: &str,
    cache_control: &ClientCacheControl,
) -> Option<T> {
    // Skip cache if client requested no-cache or no-store
    if !cache_control.should_use_cache() {
        debug!("Skipping cache lookup due to cache control directives: {cache_control:?}");
        return None;
    }

    match state.cache.get::<T>(cache_key).await {
        Ok(Some(cached_result)) => {
            debug!("Cache hit");
            Some(cached_result)
        }
        Ok(None) => {
            debug!("Cache miss");
            None
        }
        Err(cache_err) => {
            log_cache_error("lookup", &cache_err);
            None
        }
    }
}

/// Looks up a batch of keys in one cache read. Every key is a miss when the client asked to
/// bypass the cache or the read fails.
async fn handle_cache_get_many<T: serde::de::DeserializeOwned + Send + Sync>(
    state: &AppState,
    cache_keys: &[String],
    cache_control: &ClientCacheControl,
) -> Vec<Option<T>> {
    if cache_control.should_use_cache() {
        match state.cache.get_many::<T>(cache_keys).await {
            Ok(values) => return values,
            Err(cache_err) => log_cache_error("lookup", &cache_err),
        }
    } else {
        debug!("Skipping cache lookup due to cache control directives: {cache_control:?}");
    }
    let mut misses = Vec::with_capacity(cache_keys.len());
    for _ in cache_keys {
        misses.push(None);
    }
    misses
}

/// Common cache storage logic
async fn handle_cache_set<T: serde::Serialize + Send + Sync>(
    state: &AppState,
    cache_key: &str,
    value: &T,
    cache_control: &ClientCacheControl,
) {
    handle_cache_set_many(state, &[(cache_key, value)], cache_control).await;
}

/// Stores a batch of results in one cache write.
async fn handle_cache_set_many<T: serde::Serialize + Send + Sync>(
    state: &AppState,
    entries: &[(&str, &T)],
    cache_control: &ClientCacheControl,
) {
    // Skip caching if client requested no-store
    if cache_control.no_store {
        debug!("Skipping cache storage due to no-store directive");
        return;
    }

    if let Err(cache_err) = state.cache.set_many(entries).await {
        log_cache_error("write", &cache_err);
    }
}

/// A digest as lowercase hex.
fn to_hex(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

/// Hashes a query into a cache key: `opa:{kind}:` and the query's full SHA-256 in hex.
///
/// Equal queries must get equal keys, so the hash input is a canonical serialization: the
/// query goes through `serde_json::Value` and every object's keys are sorted, at every depth.
/// Serializing the query directly would follow the iteration order of its `HashMap` fields
/// (`context`, `attributes`), which differs between two maps holding the same entries.
///
/// The whole digest is kept: two queries whose keys collided would share one cached
/// authorization decision.
fn cache_key<Q: Serialize>(kind: &str, query: &Q) -> Result<String, String> {
    let mut canonical = serde_json::to_value(query)
        .map_err(|e| format!("Failed to serialize the {kind} query for its cache key: {e}"))?;
    // A no-op unless some crate enables serde_json's `preserve_order` feature, which would
    // turn `Value` objects back into insertion-ordered maps.
    canonical.sort_all_objects();
    let digest = Sha256::digest(canonical.to_string().as_bytes());
    Ok(format!("opa:{kind}:{}", to_hex(digest.as_slice())))
}

/// Generate a cache key for allowed queries
fn generate_allowed_cache_key(query: &AllowedQuery) -> Result<String, String> {
    cache_key("allowed", query)
}

/// Generate a cache key for user permissions queries
fn generate_user_permissions_cache_key(query: &UserPermissionsQuery) -> Result<String, String> {
    cache_key("user_permissions", query)
}

/// Generate a cache key for authorized users queries
fn generate_authorized_users_cache_key(query: &AuthorizedUsersQuery) -> Result<String, String> {
    cache_key("authorized_users", query)
}

/// Cached version of `query_allowed` with cache control support
pub async fn query_allowed_cached(
    state: &AppState,
    query: &AllowedQuery,
    cache_control: &ClientCacheControl,
) -> Result<AllowedResult, ForwardingError> {
    let cache_key = generate_allowed_cache_key(query)?;

    // Try to get from cache first
    if let Some(cached_result) =
        handle_cache_get::<AllowedResult>(state, &cache_key, cache_control).await
    {
        return Ok(cached_result);
    }

    // Cache miss or disabled - query OPA
    let result = super::allowed::query_allowed(state, query).await?;

    // Store in cache if allowed
    handle_cache_set(state, &cache_key, &result, cache_control).await;

    Ok(result)
}

/// Cached version of `query_allowed_bulk` with cache control support.
///
/// It shares cache entries with single allowed queries. The whole batch is looked up with one
/// cache read, OPA evaluates only the misses, and their results go back in one cache write.
pub async fn query_allowed_bulk_cached(
    state: &AppState,
    queries: &[AllowedQuery],
    cache_control: &ClientCacheControl,
) -> Result<BulkAuthorizationResult, ForwardingError> {
    // Handle empty queries list - for consistency with non-cached version,
    // we should still call OPA even with empty input
    if queries.is_empty() {
        return super::allowed_bulk::query_allowed_bulk(state, queries).await;
    }

    let mut cache_keys = Vec::with_capacity(queries.len());
    for query in queries {
        cache_keys.push(generate_allowed_cache_key(query)?);
    }
    let mut results =
        handle_cache_get_many::<AllowedResult>(state, &cache_keys, cache_control).await;

    let mut miss_indices = Vec::new();
    let mut misses = Vec::new();
    for (index, result) in results.iter().enumerate() {
        if result.is_none() {
            miss_indices.push(index);
            misses.push(queries[index].clone());
        }
    }
    debug!(
        "Bulk check: {} of {} results cached",
        queries.len() - misses.len(),
        queries.len()
    );

    if !misses.is_empty() {
        let fetched = super::allowed_bulk::query_allowed_bulk(state, &misses)
            .await?
            .allow;
        // OPA answers the checks in order. Any other count leaves no way to pair results with
        // checks, so nothing is cached or returned.
        if fetched.len() != misses.len() {
            return Err(ForwardingError::BulkResultCount {
                checks: misses.len(),
                results: fetched.len(),
            });
        }

        let mut entries = Vec::with_capacity(fetched.len());
        for (index, result) in miss_indices.iter().zip(&fetched) {
            entries.push((cache_keys[*index].as_str(), result));
        }
        handle_cache_set_many(state, &entries, cache_control).await;

        for (index, result) in miss_indices.into_iter().zip(fetched) {
            results[index] = Some(result);
        }
    }

    // Every slot holds a result now: a cached one, or OPA's for a miss.
    Ok(BulkAuthorizationResult {
        allow: results.into_iter().flatten().collect(),
    })
}

/// Cached version of `query_user_permissions` with cache control support
pub async fn query_user_permissions_cached(
    state: &AppState,
    query: &UserPermissionsQuery,
    cache_control: &ClientCacheControl,
) -> Result<HashMap<String, UserPermissionsResult>, ForwardingError> {
    let cache_key = generate_user_permissions_cache_key(query)?;

    // Try to get from cache first
    if let Some(cached_result) =
        handle_cache_get::<HashMap<String, UserPermissionsResult>>(state, &cache_key, cache_control)
            .await
    {
        return Ok(cached_result);
    }

    // Cache miss or disabled - query OPA
    let result = super::user_permissions::query_user_permissions(state, query).await?;

    // Store in cache if allowed
    handle_cache_set(state, &cache_key, &result, cache_control).await;

    Ok(result)
}

/// Cached version of `query_authorized_users` with cache control support
pub async fn query_authorized_users_cached(
    state: &AppState,
    query: &AuthorizedUsersQuery,
    cache_control: &ClientCacheControl,
) -> Result<AuthorizedUsersResult, ForwardingError> {
    let cache_key = generate_authorized_users_cache_key(query)?;

    // Try to get from cache first
    if let Some(cached_result) =
        handle_cache_get::<AuthorizedUsersResult>(state, &cache_key, cache_control).await
    {
        return Ok(cached_result);
    }

    // Cache miss or disabled - query OPA
    let result = super::authorized_users::query_authorized_users(state, query).await?;

    // Store in cache if allowed
    handle_cache_set(state, &cache_key, &result, cache_control).await;

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::fake_redis::{FakeRedis, Mode};
    use crate::cache::memory::InMemoryCache;
    use crate::cache::redis::{RedisCache, OPERATION_TIMEOUT};
    use crate::cache::Cache;
    use crate::opa_client::allowed::{Resource, User};
    use crate::test_utils::{LogCapture, TestFixture, TestResponse};
    use axum::body::Body;
    use http::{Method, StatusCode};
    use serde_json::json;
    use std::collections::HashMap;
    use wiremock::{matchers, Mock, ResponseTemplate};

    #[test]
    fn test_to_hex_renders_the_whole_digest() {
        let digest = Sha256::digest(b"abc");
        assert_eq!(
            to_hex(digest.as_slice()),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// The key format, pinned: a change here moves every cache entry, so it must be deliberate.
    #[test]
    fn test_cache_key_is_the_prefix_and_the_full_sha256() {
        let allowed: AllowedQuery = serde_json::from_str(
            r#"{"user":{"key":"u1"},"action":"read","resource":{"type":"doc"}}"#,
        )
        .unwrap();
        // SHA-256 of the canonical JSON {"action":"read","resource":{"type":"doc"},"user":{"key":"u1"}}
        assert_eq!(
            generate_allowed_cache_key(&allowed).unwrap(),
            "opa:allowed:746b996a447e8d4502333e78274ded3cf8632983a2149ee0975d0bfce848650a"
        );

        let user_permissions: UserPermissionsQuery =
            serde_json::from_str(r#"{"user":{"key":"u1"}}"#).unwrap();
        let authorized_users: AuthorizedUsersQuery =
            serde_json::from_str(r#"{"action":"read","resource":{"type":"doc"}}"#).unwrap();
        let keys = [
            (
                "opa:allowed:",
                generate_allowed_cache_key(&allowed).unwrap(),
            ),
            (
                "opa:user_permissions:",
                generate_user_permissions_cache_key(&user_permissions).unwrap(),
            ),
            (
                "opa:authorized_users:",
                generate_authorized_users_cache_key(&authorized_users).unwrap(),
            ),
        ];
        for (prefix, key) in keys {
            let Some(hash) = key.strip_prefix(prefix) else {
                panic!("{key} is not under {prefix}");
            };
            assert_eq!(hash.len(), 64, "{key}");
            assert!(
                hash.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "{key}"
            );
        }
    }

    /// Every ordering of `items`.
    fn permutations(items: &[usize]) -> Vec<Vec<usize>> {
        if items.len() <= 1 {
            return vec![items.to_vec()];
        }
        let mut all = Vec::new();
        for (index, first) in items.iter().enumerate() {
            let mut rest = items.to_vec();
            rest.remove(index);
            for mut tail in permutations(&rest) {
                tail.insert(0, *first);
                all.push(tail);
            }
        }
        all
    }

    /// The same four-entry JSON object as text, in all 24 entry orders. One entry holds a
    /// nested object whose own keys also swap order, so sorting has to recurse.
    fn permuted_objects() -> Vec<String> {
        let mut objects = Vec::new();
        for (index, order) in permutations(&[0, 1, 2, 3]).into_iter().enumerate() {
            let nested = if index % 2 == 0 {
                r#"{"hour":9,"day":"mon"}"#
            } else {
                r#"{"day":"mon","hour":9}"#
            };
            let mut entries = Vec::new();
            for entry in order {
                entries.push(match entry {
                    0 => r#""region":"eu""#.to_string(),
                    1 => r#""ip":"10.0.0.1""#.to_string(),
                    2 => format!(r#""time":{nested}"#),
                    _ => r#""tier":["gold",2]"#.to_string(),
                });
            }
            objects.push(format!("{{{}}}", entries.join(",")));
        }
        objects
    }

    /// An `/allowed` request body whose maps all hold `object`.
    fn allowed_body(object: &str) -> String {
        format!(
            r#"{{"user":{{"key":"u1","attributes":{object}}},"action":"read",
                "resource":{{"type":"doc","key":"d1","tenant":"t1",
                "attributes":{object},"context":{object}}},"context":{object}}}"#
        )
    }

    /// Asserts that `key_of` gives one key, under `prefix`, for every permuted body `body_of`
    /// builds.
    fn assert_one_key_for_all_orders(
        prefix: &str,
        body_of: impl Fn(&str) -> String,
        key_of: impl Fn(&str) -> String,
    ) {
        let mut keys = std::collections::HashSet::new();
        for object in permuted_objects() {
            keys.insert(key_of(&body_of(&object)));
        }
        assert_eq!(keys.len(), 1, "map order changed the cache key: {keys:?}");
        for key in keys {
            assert!(key.starts_with(prefix), "{key} is not under {prefix}");
        }
    }

    #[test]
    fn test_allowed_cache_key_ignores_map_order() {
        assert_one_key_for_all_orders("opa:allowed:", allowed_body, |body| {
            let query: AllowedQuery = serde_json::from_str(body).unwrap();
            generate_allowed_cache_key(&query).unwrap()
        });
    }

    #[test]
    fn test_user_permissions_cache_key_ignores_map_order() {
        let body_of = |object: &str| {
            format!(
                r#"{{"user":{{"key":"u1","attributes":{object}}},"tenants":["t1"],
                    "context":{object}}}"#
            )
        };
        assert_one_key_for_all_orders("opa:user_permissions:", body_of, |body| {
            let query: UserPermissionsQuery = serde_json::from_str(body).unwrap();
            generate_user_permissions_cache_key(&query).unwrap()
        });
    }

    #[test]
    fn test_authorized_users_cache_key_ignores_map_order() {
        let body_of = |object: &str| {
            format!(
                r#"{{"action":"read","resource":{{"type":"doc","attributes":{object},
                    "context":{object}}},"context":{object}}}"#
            )
        };
        assert_one_key_for_all_orders("opa:authorized_users:", body_of, |body| {
            let query: AuthorizedUsersQuery = serde_json::from_str(body).unwrap();
            generate_authorized_users_cache_key(&query).unwrap()
        });
    }

    #[test]
    fn test_cache_key_changes_with_any_map_value() {
        let key_of = |body: &str| {
            let query: AllowedQuery = serde_json::from_str(body).unwrap();
            generate_allowed_cache_key(&query).unwrap()
        };
        let object = r#"{"region":"eu","time":{"hour":9,"day":"mon"}}"#;
        let base = key_of(&allowed_body(object));
        let variants = [
            r#"{"region":"us","time":{"hour":9,"day":"mon"}}"#,
            r#"{"region":"eu","time":{"hour":10,"day":"mon"}}"#,
            r#"{"region":"eu","time":{"hour":9}}"#,
            r#"{"region":"eu"}"#,
        ];
        for variant in variants {
            assert_ne!(base, key_of(&allowed_body(variant)), "{variant}");
        }
        assert_ne!(
            base,
            key_of(&allowed_body(object).replace(r#""u1""#, r#""u2""#))
        );
    }

    /// Sends `bodies` to `uri` in order and returns each response.
    async fn post_raw(fixture: &TestFixture, uri: &str, bodies: &[String]) -> Vec<TestResponse> {
        let mut responses = Vec::new();
        for body in bodies {
            let request = fixture
                .request_builder(Method::POST, uri)
                .body(Body::from(body.clone()))
                .unwrap();
            responses.push(fixture.send(request).await);
        }
        responses
    }

    /// Sends one `/allowed` query four times, its maps in a different order each time, and
    /// expects one OPA call: every request after the first is a cache hit. With `redis`, waits
    /// for the first result's background write before sending the rest.
    async fn assert_repeat_allowed_requests_hit(fixture: &TestFixture, redis: Option<&FakeRedis>) {
        fixture
            .add_opa_mock(
                Method::POST,
                "/v1/data/permit/root",
                json!({"result": {"allow": true, "result": true}}),
                StatusCode::OK,
                1,
            )
            .await;
        let mut bodies = Vec::new();
        for object in permuted_objects().into_iter().step_by(6) {
            bodies.push(allowed_body(&object));
        }
        assert_eq!(bodies.len(), 4);

        let (first, rest) = bodies.split_at(1);
        let mut responses = post_raw(fixture, "/allowed", first).await;
        if let Some(redis) = redis {
            redis.wait_for_commands("SETEX", 1).await;
        }
        responses.extend(post_raw(fixture, "/allowed", rest).await);
        for response in responses {
            response.assert_ok();
            assert!(response.json_as::<AllowedResult>().allow);
        }
        fixture.opa_mock.verify().await;
    }

    #[tokio::test]
    async fn test_repeat_allowed_request_hits_the_in_memory_cache() {
        let cache = Cache::InMemory(InMemoryCache::new(60, 128).unwrap());
        let fixture = TestFixture::new().await.with_cache(cache);
        assert_repeat_allowed_requests_hit(&fixture, None).await;
    }

    #[tokio::test]
    async fn test_repeat_allowed_request_hits_the_redis_cache() {
        let redis = FakeRedis::start().await;
        let cache = Cache::Redis(RedisCache::new(&redis.url(), 60).await.unwrap());
        let fixture = TestFixture::new().await.with_cache(cache);
        assert_repeat_allowed_requests_hit(&fixture, Some(&redis)).await;
        assert_eq!(redis.key_count(), 1);
        assert_eq!(redis.command_count("GET"), 4);
        assert_eq!(redis.command_count("SETEX"), 1);
    }

    /// Mocks OPA to allow exactly the users whose key starts with "allowed", for single and
    /// bulk checks, so every decision can be checked whatever the cache held.
    async fn mock_opa_by_user_key(fixture: &TestFixture) {
        use wiremock::{matchers, Mock, Request, ResponseTemplate};

        fn decide(check: &serde_json::Value) -> serde_json::Value {
            let user = check["user"]["key"].as_str().unwrap_or_default();
            let allow = user.starts_with("allowed");
            json!({"allow": allow, "result": allow})
        }
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/root"))
            .respond_with(|request: &Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                ResponseTemplate::new(200).set_body_json(json!({"result": decide(&body["input"])}))
            })
            .mount(&fixture.opa_mock)
            .await;
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/bulk"))
            .respond_with(|request: &Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let mut allow = Vec::new();
                for check in body["input"]["checks"].as_array().unwrap() {
                    allow.push(decide(check));
                }
                ResponseTemplate::new(200).set_body_json(json!({"result": {"allow": allow}}))
            })
            .mount(&fixture.opa_mock)
            .await;
    }

    fn check(user: &str) -> serde_json::Value {
        json!({
            "user": {"key": user, "attributes": {"plan": "pro", "region": "eu"}},
            "action": "read",
            "resource": {"type": "doc", "tenant": "t1"},
            "context": {"ip": "10.0.0.1", "region": "eu", "day": "mon", "tier": 2}
        })
    }

    /// 100 bulk checks, alternating allowed and denied users, and their expected decisions.
    fn hundred_checks() -> (serde_json::Value, Vec<bool>) {
        let mut checks = Vec::new();
        let mut expected = Vec::new();
        for index in 0..100 {
            let allowed = index % 2 == 0;
            let prefix = if allowed { "allowed" } else { "denied" };
            checks.push(check(&format!("{prefix}-{index}")));
            expected.push(allowed);
        }
        (json!(checks), expected)
    }

    fn bulk_decisions(response: &TestResponse) -> Vec<bool> {
        response.assert_ok();
        let mut decisions = Vec::new();
        for result in response.json_as::<BulkAuthorizationResult>().allow {
            decisions.push(result.allow);
        }
        decisions
    }

    fn single_decision(response: &TestResponse) -> bool {
        response.assert_ok();
        response.json_as::<AllowedResult>().allow
    }

    fn opa_bulk_calls(requests: &[wiremock::Request]) -> usize {
        let mut calls = 0;
        for request in requests {
            if request.url.path() == "/v1/data/permit/bulk" {
                calls += 1;
            }
        }
        calls
    }

    /// Takes Redis down with `outage` and checks that only the first check waits on it: after
    /// that the breaker is open, single and bulk checks skip Redis, and every decision still
    /// matches OPA's. Then Redis recovers and the bulk check is served from the cache again.
    async fn assert_redis_outage_is_cheap(outage: Mode) {
        let redis = FakeRedis::start().await;
        let cache = RedisCache::new(&redis.url(), 60).await.unwrap();
        let fixture = TestFixture::new()
            .await
            .with_cache(Cache::Redis(cache.clone()));
        mock_opa_by_user_key(&fixture).await;
        let (checks, expected) = hundred_checks();

        // Warm the cache: one MGET, then all 100 results in one background pipeline.
        let warm = fixture.post("/allowed/bulk", &checks).await;
        assert_eq!(bulk_decisions(&warm), expected);
        redis.wait_for_commands("SETEX", 100).await;
        assert_eq!(redis.command_count("MGET"), 1);
        assert_eq!(redis.command_count("GET"), 0);

        let logs = LogCapture::start();
        redis.set_mode(outage);

        // The first check waits for Redis at most once.
        let started = std::time::Instant::now();
        let first = fixture.post("/allowed", &check("allowed-first")).await;
        let first_elapsed = started.elapsed();
        assert!(single_decision(&first));
        assert!(
            first_elapsed < OPERATION_TIMEOUT * 2,
            "first check took {first_elapsed:?}"
        );
        assert_eq!(cache.breaker_state().name(), "open");

        // With the breaker open, nothing reaches Redis. The bound is half the Redis operation
        // timeout, so even one wait on Redis would fail it.
        let commands_when_opened = redis.total_commands();
        let started = std::time::Instant::now();
        let single = fixture.post("/allowed", &check("denied-single")).await;
        let single_elapsed = started.elapsed();
        let started = std::time::Instant::now();
        let bulk = fixture.post("/allowed/bulk", &checks).await;
        let bulk_elapsed = started.elapsed();

        assert!(!single_decision(&single));
        assert_eq!(bulk_decisions(&bulk), expected);
        let bound = OPERATION_TIMEOUT / 2;
        assert!(
            single_elapsed < bound,
            "single check took {single_elapsed:?}"
        );
        assert!(
            bulk_elapsed < bound,
            "100 bulk checks took {bulk_elapsed:?}"
        );
        assert_eq!(redis.total_commands(), commands_when_opened);

        // One warning for the whole outage, from the breaker, and none per request.
        let mut warnings = Vec::new();
        for line in logs.lines() {
            if line.starts_with("WARN") {
                warnings.push(line);
            }
        }
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("Circuit breaker open"), "{warnings:?}");

        // Redis recovers: the breaker closes and the cached results serve the bulk check.
        redis.set_mode(Mode::Serving);
        cache.probe_until_closed().await;
        let opa_bulk_calls_before =
            opa_bulk_calls(&fixture.opa_mock.received_requests().await.unwrap());
        let cached = fixture.post("/allowed/bulk", &checks).await;
        assert_eq!(bulk_decisions(&cached), expected);
        let opa_bulk_calls_after =
            opa_bulk_calls(&fixture.opa_mock.received_requests().await.unwrap());
        assert_eq!(opa_bulk_calls_after, opa_bulk_calls_before);

        // The outage and the recovery took under a minute, so the breaker logged one line: the
        // opening. Its later changes wait for the next minute's summary.
        let lines = logs.lines();
        let mut breaker_lines = Vec::new();
        for line in &lines {
            if line.to_lowercase().contains("circuit breaker") {
                breaker_lines.push(line);
            }
        }
        assert_eq!(breaker_lines.len(), 1, "{breaker_lines:?}");

        // Cache keys derive from request data, so no log line may carry one.
        for line in lines {
            assert!(
                !line.contains("opa:allowed:"),
                "a cache key was logged: {line}"
            );
        }
    }

    #[tokio::test]
    async fn test_paused_redis_costs_one_timeout() {
        assert_redis_outage_is_cheap(Mode::Paused).await;
    }

    #[tokio::test]
    async fn test_stopped_redis_costs_one_failure() {
        assert_redis_outage_is_cheap(Mode::Stopped).await;
    }

    #[tokio::test]
    async fn test_bulk_honors_no_store_and_no_cache() {
        let cache = Cache::InMemory(InMemoryCache::new(60, 128).unwrap());
        let fixture = TestFixture::new().await.with_cache(cache);
        mock_opa_by_user_key(&fixture).await;
        let checks = json!([check("allowed-1"), check("denied-2")]);

        let mut opa_calls = Vec::new();
        for directive in ["no-store", "", "no-cache", ""] {
            let mut headers = Vec::new();
            if !directive.is_empty() {
                headers.push(("Cache-Control", directive));
            }
            let response = fixture
                .post_with_headers("/allowed/bulk", &checks, &headers)
                .await;
            assert_eq!(bulk_decisions(&response), [true, false]);
            let requests = fixture.opa_mock.received_requests().await.unwrap();
            opa_calls.push(opa_bulk_calls(&requests));
        }

        // no-store: OPA answers and nothing is cached. No directive: OPA again, and the results
        // are cached. no-cache: OPA despite the cache. No directive: served from the cache.
        assert_eq!(opa_calls, [1, 2, 3, 3]);
    }

    #[tokio::test]
    async fn test_bulk_rejects_a_short_opa_reply() {
        let cache = Cache::InMemory(InMemoryCache::new(60, 128).unwrap());
        let fixture = TestFixture::new().await.with_cache(cache);
        fixture
            .add_opa_mock(
                Method::POST,
                "/v1/data/permit/bulk",
                json!({"result": {"allow": [{"allow": true, "result": true}]}}),
                StatusCode::OK,
                1,
            )
            .await;
        let checks = json!([check("allowed-1"), check("allowed-2")]);

        let response = fixture.post("/allowed/bulk", &checks).await;

        response.assert_status(StatusCode::BAD_GATEWAY);
        let mut keys = Vec::new();
        for user in ["allowed-1", "allowed-2"] {
            let query: AllowedQuery = serde_json::from_value(check(user)).unwrap();
            keys.push(generate_allowed_cache_key(&query).unwrap());
        }
        let cached = fixture.state.cache.get_many::<AllowedResult>(&keys);
        assert_eq!(
            cached.await.unwrap(),
            [None, None],
            "a short reply was cached"
        );
    }

    #[tokio::test]
    async fn test_repeat_bulk_request_hits_the_cache() {
        let cache = Cache::InMemory(InMemoryCache::new(60, 128).unwrap());
        let fixture = TestFixture::new().await.with_cache(cache);
        fixture
            .add_opa_mock(
                Method::POST,
                "/v1/data/permit/bulk",
                json!({"result": {"allow": [{"allow": true, "result": true}]}}),
                StatusCode::OK,
                1,
            )
            .await;
        let objects = permuted_objects();
        let bodies = [
            format!("[{}]", allowed_body(&objects[0])),
            format!("[{}]", allowed_body(&objects[23])),
        ];

        for response in post_raw(&fixture, "/allowed/bulk", &bodies).await {
            response.assert_ok();
            assert!(response.json_as::<BulkAuthorizationResult>().allow[0].allow);
        }
        fixture.opa_mock.verify().await;
    }

    #[tokio::test]
    async fn test_allowed_cache_respects_no_cache() {
        let fixture = TestFixture::new().await;

        let query = AllowedQuery {
            user: User {
                key: "user-123".to_string(),
                first_name: Some("Test".to_string()),
                last_name: Some("User".to_string()),
                email: Some("test@example.com".to_string()),
                attributes: HashMap::new(),
            },
            action: "view".to_string(),
            resource: Resource {
                r#type: "document".to_string(),
                key: Some("doc-123".to_string()),
                tenant: Some("test_tenant".to_string()),
                attributes: HashMap::new(),
                context: HashMap::new(),
            },
            context: HashMap::new(),
            sdk: None,
        };

        // Setup mock for two calls (since cache should be bypassed)
        fixture
            .add_opa_mock(
                Method::POST,
                "/v1/data/permit/root",
                json!({
                    "result": {
                        "allow": true,
                        "result": true
                    }
                }),
                StatusCode::OK,
                2, // Expect two calls
            )
            .await;

        let no_cache_control = ClientCacheControl {
            no_cache: true,
            no_store: false,
            max_age: None,
        };

        // First call should hit OPA
        let result1 = query_allowed_cached(&fixture.state, &query, &no_cache_control)
            .await
            .unwrap();
        assert!(result1.allow);

        // Second call should also hit OPA (cache bypassed)
        let result2 = query_allowed_cached(&fixture.state, &query, &no_cache_control)
            .await
            .unwrap();
        assert!(result2.allow);

        fixture.opa_mock.verify().await;
    }

    #[tokio::test]
    async fn test_allowed_cache_respects_no_store() {
        let fixture = TestFixture::new().await;

        let query = AllowedQuery {
            user: User {
                key: "user-456".to_string(),
                first_name: Some("Test".to_string()),
                last_name: Some("User".to_string()),
                email: Some("test@example.com".to_string()),
                attributes: HashMap::new(),
            },
            action: "view".to_string(),
            resource: Resource {
                r#type: "document".to_string(),
                key: Some("doc-456".to_string()),
                tenant: Some("test_tenant".to_string()),
                attributes: HashMap::new(),
                context: HashMap::new(),
            },
            context: HashMap::new(),
            sdk: None,
        };

        // Setup mock for two calls
        fixture
            .add_opa_mock(
                Method::POST,
                "/v1/data/permit/root",
                json!({
                    "result": {
                        "allow": true,
                        "result": true
                    }
                }),
                StatusCode::OK,
                2, // Expect two calls since result won't be stored
            )
            .await;

        let no_store_control = ClientCacheControl {
            no_cache: false,
            no_store: true,
            max_age: None,
        };

        // First call should hit OPA and not store in cache
        let result1 = query_allowed_cached(&fixture.state, &query, &no_store_control)
            .await
            .unwrap();
        assert!(result1.allow);

        // Second call should hit OPA again (not stored in cache)
        let result2 = query_allowed_cached(&fixture.state, &query, &no_store_control)
            .await
            .unwrap();
        assert!(result2.allow);

        fixture.opa_mock.verify().await;
    }

    #[tokio::test]
    async fn test_allowed_cache_default_behavior() {
        let mut fixture = TestFixture::new().await;

        // Replace the null cache with an in-memory cache for this test
        fixture.state.cache = Arc::new(Cache::InMemory(InMemoryCache::new(60, 128).unwrap()));

        let query = AllowedQuery {
            user: User {
                key: "user-789".to_string(),
                first_name: Some("Test".to_string()),
                last_name: Some("User".to_string()),
                email: Some("test@example.com".to_string()),
                attributes: HashMap::new(),
            },
            action: "view".to_string(),
            resource: Resource {
                r#type: "document".to_string(),
                key: Some("doc-789".to_string()),
                tenant: Some("test_tenant".to_string()),
                attributes: HashMap::new(),
                context: HashMap::new(),
            },
            context: HashMap::new(),
            sdk: None,
        };

        // Setup mock for one call only (cache should work)
        fixture
            .add_opa_mock(
                Method::POST,
                "/v1/data/permit/root",
                json!({
                    "result": {
                        "allow": true,
                        "result": true
                    }
                }),
                StatusCode::OK,
                1, // Only expect one call
            )
            .await;

        let default_control = ClientCacheControl::default();

        // First call should hit OPA
        let result1 = query_allowed_cached(&fixture.state, &query, &default_control)
            .await
            .unwrap();
        assert!(result1.allow);

        // Second call should hit cache
        let result2 = query_allowed_cached(&fixture.state, &query, &default_control)
            .await
            .unwrap();
        assert!(result2.allow);
        assert_eq!(result1, result2);

        fixture.opa_mock.verify().await;
    }

    #[test]
    fn test_cache_key_generation() {
        let query1 = AllowedQuery {
            user: User {
                key: "user-123".to_string(),
                first_name: Some("Test".to_string()),
                last_name: Some("User".to_string()),
                email: Some("test@example.com".to_string()),
                attributes: HashMap::new(),
            },
            action: "view".to_string(),
            resource: Resource {
                r#type: "document".to_string(),
                key: Some("doc-123".to_string()),
                tenant: Some("test_tenant".to_string()),
                attributes: HashMap::new(),
                context: HashMap::new(),
            },
            context: HashMap::new(),
            sdk: None,
        };

        let query2 = query1.clone();
        let mut query3 = query1.clone();
        query3.action = "edit".to_string();

        let key1 = generate_allowed_cache_key(&query1).unwrap();
        let key2 = generate_allowed_cache_key(&query2).unwrap();
        let key3 = generate_allowed_cache_key(&query3).unwrap();

        // Same queries should generate same keys
        assert_eq!(key1, key2);

        // Different queries should generate different keys
        assert_ne!(key1, key3);

        // Keys should have the correct prefix
        assert!(key1.starts_with("opa:allowed:"));
        assert!(key3.starts_with("opa:allowed:"));
    }

    #[test]
    fn test_cache_key_collision_resistance() {
        // Test that similar but different queries generate different cache keys
        let base_query = AllowedQuery {
            user: User {
                key: "user".to_string(),
                first_name: None,
                last_name: None,
                email: None,
                attributes: HashMap::new(),
            },
            action: "read".to_string(),
            resource: Resource {
                r#type: "document".to_string(),
                key: Some("doc".to_string()),
                tenant: Some("tenant".to_string()),
                attributes: HashMap::new(),
                context: HashMap::new(),
            },
            context: HashMap::new(),
            sdk: None,
        };

        let mut query_with_different_user = base_query.clone();
        query_with_different_user.user.key = "user2".to_string();

        let mut query_with_different_action = base_query.clone();
        query_with_different_action.action = "write".to_string();

        let mut query_with_context = base_query.clone();
        query_with_context
            .context
            .insert("key".to_string(), serde_json::json!("value"));

        // Generate cache keys
        let key_base = generate_allowed_cache_key(&base_query).unwrap();
        let key_user = generate_allowed_cache_key(&query_with_different_user).unwrap();
        let key_action = generate_allowed_cache_key(&query_with_different_action).unwrap();
        let key_context = generate_allowed_cache_key(&query_with_context).unwrap();

        // All keys should be different
        let keys = [&key_base, &key_user, &key_action, &key_context];
        for (i, key1) in keys.iter().enumerate() {
            for (j, key2) in keys.iter().enumerate() {
                if i != j {
                    assert_ne!(key1, key2, "Cache keys should be unique");
                }
            }
        }
    }

    #[tokio::test]
    async fn test_bulk_cache_efficiency() {
        let mut fixture = TestFixture::new().await;

        // Replace with in-memory cache to test actual caching
        fixture.state.cache = Arc::new(Cache::InMemory(InMemoryCache::new(60, 128).unwrap()));

        // Create three queries where we'll cache the first two
        let query1 = AllowedQuery {
            user: User {
                key: "user-1".to_string(),
                first_name: None,
                last_name: None,
                email: None,
                attributes: HashMap::new(),
            },
            action: "read".to_string(),
            resource: Resource {
                r#type: "document".to_string(),
                key: Some("doc-1".to_string()),
                tenant: Some("tenant".to_string()),
                attributes: HashMap::new(),
                context: HashMap::new(),
            },
            context: HashMap::new(),
            sdk: None,
        };

        let mut query2 = query1.clone();
        query2.user.key = "user-2".to_string();
        query2.resource.key = Some("doc-2".to_string());

        let mut query3 = query1.clone();
        query3.user.key = "user-3".to_string();
        query3.resource.key = Some("doc-3".to_string());

        let default_control = ClientCacheControl::default();

        // Set up a universal mock for individual caching requests
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/root"))
            .respond_with(|req: &wiremock::Request| {
                let body_str = String::from_utf8_lossy(&req.body);
                if body_str.contains("user-1") {
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"result": {"allow": true, "result": true}}))
                } else if body_str.contains("user-2") {
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"result": {"allow": false, "result": false}}))
                } else {
                    ResponseTemplate::new(500).set_body_string("Unexpected individual query")
                }
            })
            .expect(2) // Expect exactly 2 individual calls for caching query1 and query2
            .mount(&fixture.opa_mock)
            .await;

        // Cache first two queries individually
        let _ = query_allowed_cached(&fixture.state, &query1, &default_control)
            .await
            .unwrap();
        let _ = query_allowed_cached(&fixture.state, &query2, &default_control)
            .await
            .unwrap();

        // Now test bulk operation - should only query OPA for query3
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/bulk"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"result": {"allow": [{"allow": true, "result": true}]}})),
            )
            .expect(1) // Only one bulk call for the uncached query
            .mount(&fixture.opa_mock)
            .await;

        let bulk_result = query_allowed_bulk_cached(
            &fixture.state,
            &[query1.clone(), query2.clone(), query3.clone()],
            &default_control,
        )
        .await
        .unwrap();

        // Verify results
        assert_eq!(bulk_result.allow.len(), 3);
        assert!(bulk_result.allow[0].allow); // From cache (query1)
        assert!(!bulk_result.allow[1].allow); // From cache (query2)
        assert!(bulk_result.allow[2].allow); // From OPA (query3)

        fixture.opa_mock.verify().await;
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "one scenario: five queries, their mocks and the order checks"
    )]
    async fn test_bulk_preserves_query_order() {
        let mut fixture = TestFixture::new().await;

        // Replace with in-memory cache to test actual caching
        fixture.state.cache = Arc::new(Cache::InMemory(InMemoryCache::new(60, 128).unwrap()));

        // Create five queries with distinct identifiable results
        let query_a = AllowedQuery {
            user: User {
                key: "user-a".to_string(),
                first_name: None,
                last_name: None,
                email: None,
                attributes: HashMap::new(),
            },
            action: "read".to_string(),
            resource: Resource {
                r#type: "document".to_string(),
                key: Some("doc-a".to_string()),
                tenant: Some("tenant".to_string()),
                attributes: HashMap::new(),
                context: HashMap::new(),
            },
            context: HashMap::new(),
            sdk: None,
        };

        let mut query_b = query_a.clone();
        query_b.user.key = "user-b".to_string();
        query_b.resource.key = Some("doc-b".to_string());

        let mut query_c = query_a.clone();
        query_c.user.key = "user-c".to_string();
        query_c.resource.key = Some("doc-c".to_string());

        let mut query_d = query_a.clone();
        query_d.user.key = "user-d".to_string();
        query_d.resource.key = Some("doc-d".to_string());

        let mut query_e = query_a.clone();
        query_e.user.key = "user-e".to_string();
        query_e.resource.key = Some("doc-e".to_string());

        let default_control = ClientCacheControl::default();

        // Set up a universal mock that responds differently based on the request content
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/root"))
            .respond_with(|req: &wiremock::Request| {
                let body_str = String::from_utf8_lossy(&req.body);
                if body_str.contains("user-a") {
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"result": {"allow": true, "result": true}}))
                } else if body_str.contains("user-c") {
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"result": {"allow": false, "result": false}}))
                } else if body_str.contains("user-e") {
                    ResponseTemplate::new(200)
                        .set_body_json(json!({"result": {"allow": true, "result": true}}))
                } else {
                    ResponseTemplate::new(500).set_body_string("Unexpected query")
                }
            })
            .expect(3) // Expect exactly 3 individual calls
            .mount(&fixture.opa_mock)
            .await;

        // Pre-cache queries A, C, and E
        let result_a = query_allowed_cached(&fixture.state, &query_a, &default_control)
            .await
            .unwrap();
        assert!(result_a.allow, "Query A should be cached as true");

        let result_c = query_allowed_cached(&fixture.state, &query_c, &default_control)
            .await
            .unwrap();
        assert!(!result_c.allow, "Query C should be cached as false");

        let result_e = query_allowed_cached(&fixture.state, &query_e, &default_control)
            .await
            .unwrap();
        assert!(result_e.allow, "Query E should be cached as true");

        // Now test bulk operation with order: A(cached=true), B(uncached), C(cached=false), D(uncached), E(cached=true)
        // Should only query OPA for B and D
        Mock::given(matchers::method("POST"))
            .and(matchers::path("/v1/data/permit/bulk"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "result": {
                    "allow": [
                        {"allow": false, "result": false}, // Result for B
                        {"allow": true, "result": true}    // Result for D
                    ]
                }
            })))
            .expect(1) // Only one bulk call for the uncached queries B and D
            .mount(&fixture.opa_mock)
            .await;

        let bulk_result = query_allowed_bulk_cached(
            &fixture.state,
            &[
                query_a.clone(),
                query_b.clone(),
                query_c.clone(),
                query_d.clone(),
                query_e.clone(),
            ],
            &default_control,
        )
        .await
        .unwrap();

        // Verify results are in the exact same order as input queries
        assert_eq!(bulk_result.allow.len(), 5);

        // Query A (index 0): cached result should be true
        assert!(
            bulk_result.allow[0].allow,
            "Query A result should be true (from cache)"
        );

        // Query B (index 1): OPA result should be false (first result from bulk response)
        assert!(
            !bulk_result.allow[1].allow,
            "Query B result should be false (from OPA)"
        );

        // Query C (index 2): cached result should be false
        assert!(
            !bulk_result.allow[2].allow,
            "Query C result should be false (from cache)"
        );

        // Query D (index 3): OPA result should be true (second result from bulk response)
        assert!(
            bulk_result.allow[3].allow,
            "Query D result should be true (from OPA)"
        );

        // Query E (index 4): cached result should be true
        assert!(
            bulk_result.allow[4].allow,
            "Query E result should be true (from cache)"
        );

        fixture.opa_mock.verify().await;
    }
}
