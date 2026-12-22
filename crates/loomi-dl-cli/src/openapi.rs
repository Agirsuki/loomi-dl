use loomi_dl_core::accounts::{
    AccountRemoveResult, OAuthPollView, OAuthStartView, QrPollView, QrStartView,
};
use loomi_dl_core::bt_engine::{BtFileEntryView, BtInspectView};
use loomi_dl_core::engine::{
    CaptchaSubmitResult, CreateTaskRequest, CreateTaskResponse, RemoveTaskResult, TaskListView,
};
use loomi_dl_core::models::{
    AccountProfile, AccountRequiredView, AccountStatus, AccountView, AuthMethod, AuthSessionEvent,
    AuthSessionKind, AuthSessionStatus, BatchFailedItem, BatchResult, CaptchaChallengeType,
    CaptchaChallengeView, CaptchaSubmitPayload, ChecksumAlgorithm, CredentialBinding,
    CredentialBindingMode, DetectKind, ExpectedChecksum, FileProgressItem, HandoffContext,
    HandoffMode, PluginFailureItem, PluginReloadResult, PluginSource, PluginUninstallResult,
    PluginUpdateApplyResult, PluginUpdateCheckResult, PluginUpdateItem, PluginUpdateRequest,
    PluginUpdateStatus, PluginView, ProgressPayload, ProtocolKind, ProxyMode, SettingsPatch,
    SettingsView, ShareEntry, StagingCleanupMode, StagingNoticeStatus, StagingNoticeView,
    StagingPromptView, TaskFileEntry, TaskState, TaskView, TransferOutput,
};
use loomi_dl_core::share_session::{ShareListDirView, ShareOpenView};
use loomi_dl_core::staging::StagingListView;
use loomi_dl_core::stream_engine::{StreamAudioTrackView, StreamInspectView, StreamVariantView};
use loomi_dl_core::{DetectInvalidItem, DetectItem, DetectRequest, DetectResult, ErrorDetail};
use serde::Serialize;
use utoipa::openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme};
use utoipa::{Modify, OpenApi, ToSchema};

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
    pub api_version: u32,
    pub uptime_secs: u64,
}

struct SecurityAddon;

impl Modify for SecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearerAuth",
            SecurityScheme::Http(
                HttpBuilder::new()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("token")
                    .build(),
            ),
        );
    }
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "loomi-dl HTTP API",
        version = env!("CARGO_PKG_VERSION"),
        description = "Local loopback REST + SSE API for the loomi-dl multi-protocol and JS-plugin download engine."
    ),
    modifiers(&SecurityAddon),
    components(schemas(
        HealthResponse,
        ErrorDetail,
        DetectRequest,
        DetectResult,
        DetectItem,
        DetectInvalidItem,
        DetectKind,
        CreateTaskRequest,
        CreateTaskResponse,
        TaskListView,
        TaskView,
        TaskState,
        TaskFileEntry,
        TransferOutput,
        ProtocolKind,
        ChecksumAlgorithm,
        ExpectedChecksum,
        StagingPromptView,
        AccountRequiredView,
        RemoveTaskResult,
        BatchResult,
        BatchFailedItem,
        ProgressPayload,
        FileProgressItem,
        SettingsView,
        SettingsPatch,
        ProxyMode,
        StreamInspectView,
        StreamVariantView,
        StreamAudioTrackView,
        BtInspectView,
        BtFileEntryView,
        PluginView,
        PluginSource,
        PluginReloadResult,
        PluginFailureItem,
        PluginUninstallResult,
        PluginUpdateStatus,
        PluginUpdateItem,
        PluginUpdateCheckResult,
        PluginUpdateApplyResult,
        PluginUpdateRequest,
        AuthMethod,
        CredentialBinding,
        CredentialBindingMode,
        ShareOpenView,
        ShareListDirView,
        ShareEntry,
        AccountView,
        AccountStatus,
        AccountProfile,
        AccountRemoveResult,
        QrStartView,
        QrPollView,
        OAuthStartView,
        OAuthPollView,
        AuthSessionKind,
        AuthSessionStatus,
        AuthSessionEvent,
        StagingListView,
        StagingNoticeView,
        StagingNoticeStatus,
        StagingCleanupMode,
        CaptchaChallengeView,CaptchaChallengeType,HandoffMode,HandoffContext,CaptchaSubmitPayload,
        CaptchaSubmitResult
    ))
)]
struct BaseApiDoc;

/// Builds the complete OpenAPI 3.1.0 specification including every REST route exposed by `serve.rs`.
pub fn build_openapi_doc() -> serde_json::Value {
    use serde_json::{Map, Value, json};

    let doc = BaseApiDoc::openapi();
    let mut root = serde_json::to_value(&doc)
        .expect("serialize base openapi")
        .as_object()
        .cloned()
        .expect("openapi root must be object");

    let sref = |name: &str| json!({ "$ref": format!("#/components/schemas/{name}") });
    let json_content = |schema: Value| json!({ "application/json": { "schema": schema } });
    let err_schema = || {
        json!({
            "type": "object",
            "required": ["error"],
            "properties": {
                "error": sref("ErrorDetail")
            }
        })
    };
    let path_param = |name: &str, desc: &str| {
        json!({
            "name": name,
            "in": "path",
            "required": true,
            "description": desc,
            "schema": { "type": "string", "minLength": 1 }
        })
    };
    let query_param = |name: &str, desc: &str, schema: Value| {
        json!({
            "name": name,
            "in": "query",
            "required": false,
            "description": desc,
            "schema": schema
        })
    };
    let req_body = |schema: Value, required: bool| {
        json!({
            "required": required,
            "content": json_content(schema)
        })
    };
    let ok_resp = |status: &'static str, desc: &str, schema: Value| {
        (
            status,
            json!({
                "description": desc,
                "content": json_content(schema)
            }),
        )
    };

    let mut paths_map = Map::new();
    let mut add_op = |route: &str,
                      verb: &str,
                      summary: &str,
                      secure: bool,
                      params: Vec<Value>,
                      body: Option<Value>,
                      ok: (&str, Value),
                      extra_errors: &[(&str, &str)]| {
        let mut op = Map::new();
        op.insert("summary".to_string(), json!(summary));
        if !params.is_empty() {
            op.insert("parameters".to_string(), Value::Array(params));
        }
        if let Some(b) = body {
            op.insert("requestBody".to_string(), b);
        }
        let mut responses = Map::new();
        responses.insert(ok.0.to_string(), ok.1);
        if secure {
            responses.insert(
                "401".to_string(),
                json!({
                    "description": "Unauthorized or auth required",
                    "content": json_content(err_schema())
                }),
            );
        }
        for (code, desc) in extra_errors {
            responses.insert(
                (*code).to_string(),
                json!({
                    "description": desc,
                    "content": json_content(err_schema())
                }),
            );
        }
        op.insert("responses".to_string(), Value::Object(responses));
        if secure {
            op.insert("security".to_string(), json!([{ "bearerAuth": [] }]));
        }
        let entry = paths_map
            .entry(route.to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(obj) = entry.as_object_mut() {
            obj.insert(verb.to_string(), Value::Object(op));
        }
    };

    let std_errs: &[(&str, &str)] = &[
        ("400", "Invalid argument or configuration"),
        ("404", "Resource not found"),
        ("409", "State conflict or confirmation required"),
    ];
    let bad_arg_errs: &[(&str, &str)] = &[("400", "Invalid argument")];
    let task_errs: &[(&str, &str)] = &[
        ("400", "Invalid argument"),
        ("404", "Task not found"),
        ("409", "Invalid state transition or confirmation required"),
    ];

    add_op(
        "/v1/health",
        "get",
        "Unauthenticated health check",
        false,
        vec![],
        None,
        ok_resp("200", "Healthy", sref("HealthResponse")),
        &[],
    );
    add_op(
        "/v1/events",
        "get",
        "SSE event stream (7 EngineEvent types + 15s keepalive)",
        true,
        vec![],
        None,
        (
            "200",
            json!({
                "description": "Server-sent event stream",
                "content": {
                    "text/event-stream": {
                        "schema": { "type": "string" }
                    }
                }
            }),
        ),
        &[],
    );
    add_op(
        "/v1/openapi.json",
        "get",
        "OpenAPI 3.1.0 JSON contract",
        true,
        vec![],
        None,
        ok_resp(
            "200",
            "OpenAPI document",
            json!({ "type": "object", "additionalProperties": true }),
        ),
        &[],
    );
    add_op(
        "/v1/detect",
        "post",
        "Classify links offline or with bounded probe",
        true,
        vec![],
        Some(req_body(sref("DetectRequest"), true)),
        ok_resp("200", "Detection result", sref("DetectResult")),
        bad_arg_errs,
    );
    add_op(
        "/v1/tasks",
        "get",
        "Cursor-paginated task list",
        true,
        vec![
            query_param(
                "cursor",
                "Pagination cursor",
                json!({ "type": "string", "minLength": 1 }),
            ),
            query_param(
                "limit",
                "Page size (1..=200)",
                json!({ "type": "integer", "minimum": 1, "maximum": 200 }),
            ),
            query_param(
                "batchId",
                "Filter by batchId",
                json!({ "type": "string", "minLength": 1 }),
            ),
            query_param("status", "Filter by TaskState", sref("TaskState")),
        ],
        None,
        ok_resp("200", "Task page", sref("TaskListView")),
        bad_arg_errs,
    );
    add_op(
        "/v1/tasks",
        "post",
        "Create a download task",
        true,
        vec![],
        Some(req_body(sref("CreateTaskRequest"), true)),
        ok_resp("201", "Created task", sref("CreateTaskResponse")),
        std_errs,
    );
    add_op(
        "/v1/tasks/{id}",
        "get",
        "Get task details",
        true,
        vec![path_param("id", "Task ID")],
        None,
        ok_resp("200", "Task view", sref("TaskView")),
        &[("404", "Task not found")],
    );
    add_op(
        "/v1/tasks/{id}",
        "delete",
        "Remove task (default deleteFiles=false)",
        true,
        vec![
            path_param("id", "Task ID"),
            query_param(
                "deleteFiles",
                "Delete managed output files when true",
                json!({ "type": "boolean", "default": false }),
            ),
        ],
        None,
        ok_resp("200", "Remove result", sref("RemoveTaskResult")),
        task_errs,
    );
    add_op(
        "/v1/tasks/{id}/pause",
        "post",
        "Pause task",
        true,
        vec![path_param("id", "Task ID")],
        None,
        ok_resp("200", "Updated task", sref("TaskView")),
        task_errs,
    );
    add_op(
        "/v1/tasks/{id}/resume",
        "post",
        "Resume task",
        true,
        vec![path_param("id", "Task ID")],
        Some(req_body(
            json!({
                "type": "object",
                "properties": {
                    "confirmRestart": { "type": "boolean", "default": false },
                    "newSaveDir": { "type": "string", "minLength": 1 },
                    "newAccessCode": { "type": "string", "minLength": 1 }
                }
            }),
            false,
        )),
        ok_resp("200", "Updated task", sref("TaskView")),
        task_errs,
    );
    add_op(
        "/v1/tasks/{id}/cancel",
        "post",
        "Cancel task",
        true,
        vec![path_param("id", "Task ID")],
        None,
        ok_resp("200", "Updated task", sref("TaskView")),
        task_errs,
    );
    add_op(
        "/v1/tasks/{id}/stop-seeding",
        "post",
        "Stop BT seeding",
        true,
        vec![path_param("id", "Task ID")],
        None,
        ok_resp("200", "Updated task", sref("TaskView")),
        task_errs,
    );
    add_op(
        "/v1/tasks/{id}/bt-files",
        "patch",
        "Update selected BT files",
        true,
        vec![path_param("id", "Task ID")],
        Some(req_body(
            json!({
                "type": "object",
                "required": ["selectedFileIndices"],
                "properties": {
                    "selectedFileIndices": {
                        "type": "array",
                        "items": { "type": "integer", "minimum": 0 }
                    }
                }
            }),
            true,
        )),
        ok_resp("200", "Updated task", sref("TaskView")),
        task_errs,
    );
    add_op(
        "/v1/tasks/{id}/staging-confirm",
        "post",
        "Confirm or reject temporary cloud staging",
        true,
        vec![path_param("id", "Task ID")],
        Some(req_body(
            json!({
                "type": "object",
                "required": ["allow", "rememberForAccount"],
                "properties": {
                    "allow": { "type": "boolean" },
                    "rememberForAccount": { "type": "boolean" }
                }
            }),
            true,
        )),
        ok_resp("200", "Updated task", sref("TaskView")),
        task_errs,
    );
    add_op(
        "/v1/tasks/{id}/account",
        "post",
        "Switch bound account on netdisk task",
        true,
        vec![path_param("id", "Task ID")],
        Some(req_body(
            json!({
                "type": "object",
                "required": ["accountId"],
                "properties": {
                    "accountId": { "type": "string", "minLength": 1 }
                }
            }),
            true,
        )),
        ok_resp("200", "Updated task", sref("TaskView")),
        std_errs,
    );
    let task_ids_body = |extra_restart: bool| {
        let mut props = Map::new();
        props.insert(
            "taskIds".to_string(),
            json!({ "type": "array", "items": { "type": "string", "minLength": 1 } }),
        );
        if extra_restart {
            props.insert(
                "confirmRestart".to_string(),
                json!({ "type": "boolean", "default": false }),
            );
        }
        req_body(
            json!({
                "type": "object",
                "required": ["taskIds"],
                "properties": Value::Object(props)
            }),
            true,
        )
    };
    add_op(
        "/v1/tasks/batch/pause",
        "post",
        "Batch pause tasks",
        true,
        vec![],
        Some(task_ids_body(false)),
        ok_resp("200", "Batch result", sref("BatchResult")),
        bad_arg_errs,
    );
    add_op(
        "/v1/tasks/batch/resume",
        "post",
        "Batch resume tasks",
        true,
        vec![],
        Some(task_ids_body(true)),
        ok_resp("200", "Batch result", sref("BatchResult")),
        std_errs,
    );
    add_op(
        "/v1/tasks/batch/cancel",
        "post",
        "Batch cancel tasks",
        true,
        vec![],
        Some(task_ids_body(false)),
        ok_resp("200", "Batch result", sref("BatchResult")),
        bad_arg_errs,
    );
    add_op(
        "/v1/streams/inspect",
        "post",
        "Inspect HLS/DASH variants and audio tracks",
        true,
        vec![],
        Some(req_body(
            json!({
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": { "type": "string" },
                    "headers": {
                        "type": "object",
                        "additionalProperties": { "type": "string" }
                    },
                    "cookies": { "type": "string" }
                }
            }),
            true,
        )),
        ok_resp("200", "Stream inspection view", sref("StreamInspectView")),
        bad_arg_errs,
    );
    add_op(
        "/v1/bt/inspect",
        "post",
        "Inspect magnet/torrent metadata with cursor pagination (exactly one of url, torrentFilePath, or inspectToken)",
        true,
        vec![],
        Some(req_body(
            json!({
                "type": "object",
                "oneOf": [
                    {
                        "required": ["url"],
                        "not": { "anyOf": [{ "required": ["torrentFilePath"] }, { "required": ["inspectToken"] }] }
                    },
                    {
                        "required": ["torrentFilePath"],
                        "not": { "anyOf": [{ "required": ["url"] }, { "required": ["inspectToken"] }] }
                    },
                    {
                        "required": ["inspectToken"],
                        "not": { "anyOf": [{ "required": ["url"] }, { "required": ["torrentFilePath"] }] }
                    }
                ],
                "properties": {
                    "url": { "type": "string", "minLength": 1 },
                    "torrentFilePath": { "type": "string", "minLength": 1 },
                    "inspectToken": { "type": "string", "minLength": 1 },
                    "cursor": { "type": "string", "minLength": 1 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                }
            }),
            true,
        )),
        ok_resp("200", "BT inspection view", sref("BtInspectView")),
        std_errs,
    );
    add_op(
        "/v1/bt/inspect/{token}",
        "delete",
        "Close BT inspect session",
        true,
        vec![path_param("token", "BT inspect token")],
        None,
        ok_resp(
            "200",
            "Closed inspect session",
            json!({
                "type": "object",
                "required": ["closedInspectToken"],
                "properties": { "closedInspectToken": { "type": "string" } }
            }),
        ),
        &[
            ("404", "Inspect token not found"),
            ("410", "Inspect token expired"),
        ],
    );
    add_op(
        "/v1/settings",
        "get",
        "Get engine settings",
        true,
        vec![],
        None,
        ok_resp("200", "Engine settings", sref("SettingsView")),
        &[],
    );
    add_op(
        "/v1/settings",
        "patch",
        "Update engine settings",
        true,
        vec![],
        Some(req_body(sref("SettingsPatch"), true)),
        ok_resp("200", "Updated settings", sref("SettingsView")),
        bad_arg_errs,
    );
    add_op(
        "/v1/plugins",
        "get",
        "List installed plugins",
        true,
        vec![],
        None,
        ok_resp(
            "200",
            "Plugin list",
            json!({ "type": "array", "items": sref("PluginView") }),
        ),
        &[],
    );
    add_op(
        "/v1/plugins/check-updates",
        "post",
        "Check official signed plugin registry for updates (read-only)",
        true,
        vec![],
        Some(req_body(
            json!({
                "type": "object",
                "properties": {
                    "registryUrls": {
                        "type": "array",
                        "maxItems": 8,
                        "items": { "type": "string" }
                    }
                }
            }),
            false,
        )),
        ok_resp(
            "200",
            "Plugin update check result",
            sref("PluginUpdateCheckResult"),
        ),
        std_errs,
    );
    add_op(
        "/v1/plugins/update",
        "post",
        "Download, verify, and atomically apply official plugin updates",
        true,
        vec![],
        Some(req_body(sref("PluginUpdateRequest"), true)),
        ok_resp(
            "200",
            "Plugin update apply result",
            sref("PluginUpdateApplyResult"),
        ),
        std_errs,
    );
    add_op(
        "/v1/plugins/install",
        "post",
        "Install plugin package or directory",
        true,
        vec![],
        Some(req_body(
            json!({
                "type": "object",
                "required": ["path"],
                "properties": { "path": { "type": "string" } }
            }),
            true,
        )),
        ok_resp("200", "Installed plugin", sref("PluginView")),
        std_errs,
    );
    add_op(
        "/v1/plugins/reload",
        "post",
        "Reload user plugins",
        true,
        vec![],
        Some(req_body(
            json!({
                "type": "object",
                "properties": { "id": { "type": "string" } }
            }),
            false,
        )),
        ok_resp("200", "Reload summary", sref("PluginReloadResult")),
        std_errs,
    );
    add_op(
        "/v1/plugins/{id}",
        "patch",
        "Enable or disable plugin",
        true,
        vec![path_param("id", "Plugin ID")],
        Some(req_body(
            json!({
                "type": "object",
                "required": ["enabled"],
                "properties": { "enabled": { "type": "boolean" } }
            }),
            true,
        )),
        ok_resp("200", "Updated plugin", sref("PluginView")),
        std_errs,
    );
    add_op(
        "/v1/plugins/{id}",
        "delete",
        "Uninstall third-party plugin",
        true,
        vec![path_param("id", "Plugin ID")],
        None,
        ok_resp("200", "Uninstall result", sref("PluginUninstallResult")),
        std_errs,
    );
    add_op(
        "/v1/plugins/{id}/rollback",
        "post",
        "Roll back plugin to previous version or builtin",
        true,
        vec![path_param("id", "Plugin ID")],
        None,
        ok_resp("200", "Rolled-back plugin", sref("PluginView")),
        std_errs,
    );
    add_op(
        "/v1/shares/open",
        "post",
        "Open netdisk share session",
        true,
        vec![],
        Some(req_body(
            json!({
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": { "type": "string" },
                    "accessCode": { "type": "string" },
                    "handoff":sref("HandoffContext"),
                    "accountId": { "type": "string", "minLength": 1 }
                }
            }),
            true,
        )),
        ok_resp("200", "Opened share session", sref("ShareOpenView")),
        std_errs,
    );
    add_op(
        "/v1/shares/{sid}/entries",
        "get",
        "List paginated share directory entries",
        true,
        vec![
            path_param("sid", "Share session ID"),
            query_param(
                "parentId",
                "Directory parent ID",
                json!({ "type": "string" }),
            ),
            query_param("cursor", "Pagination cursor", json!({ "type": "string" })),
            query_param(
                "limit",
                "Page size (1..=200)",
                json!({ "type": "integer", "minimum": 1, "maximum": 200 }),
            ),
        ],
        None,
        ok_resp("200", "Share entries page", sref("ShareListDirView")),
        std_errs,
    );
    add_op(
        "/v1/shares/{sid}",
        "delete",
        "Close share session",
        true,
        vec![path_param("sid", "Share session ID")],
        None,
        ok_resp(
            "200",
            "Closed share session",
            json!({
                "type": "object",
                "required": ["closedSessionId"],
                "properties": { "closedSessionId": { "type": "string" } }
            }),
        ),
        &[
            ("404", "Share session not found"),
            ("410", "Share session expired"),
        ],
    );
    add_op(
        "/v1/accounts",
        "get",
        "List sanitized accounts",
        true,
        vec![query_param(
            "providerId",
            "Filter by providerId",
            json!({ "type": "string" }),
        )],
        None,
        ok_resp(
            "200",
            "Account list",
            json!({ "type": "array", "items": sref("AccountView") }),
        ),
        &[],
    );
    add_op(
        "/v1/accounts/login/qr/start",
        "post",
        "Start QR login session",
        true,
        vec![],
        Some(req_body(
            json!({
                "type": "object",
                "required": ["providerId"],
                "properties": {
                    "providerId": { "type": "string" },
                    "label": { "type": "string" },
                    "accountId": { "type": "string", "minLength": 1 }
                }
            }),
            true,
        )),
        ok_resp("200", "QR session info", sref("QrStartView")),
        std_errs,
    );
    add_op(
        "/v1/accounts/login/qr/{qrId}",
        "get",
        "Poll QR login session",
        true,
        vec![path_param("qrId", "QR session ID")],
        None,
        ok_resp("200", "QR session status", sref("QrPollView")),
        &[("404", "Session not found"), ("410", "Session expired")],
    );
    add_op(
        "/v1/accounts/login/token",
        "post",
        "Login with cookie/bearer token",
        true,
        vec![],
        Some(req_body(
            json!({
                "type": "object",
                "required": ["providerId", "tokenInput"],
                "properties": {
                    "providerId": { "type": "string" },
                    "tokenInput": { "type": "string" },
                    "label": { "type": "string" },
                    "accountId": { "type": "string", "minLength": 1 }
                }
            }),
            true,
        )),
        ok_resp("200", "Authenticated account", sref("AccountView")),
        std_errs,
    );
    add_op(
        "/v1/accounts/login/oauth/start",
        "post",
        "Start OAuth login session",
        true,
        vec![],
        Some(req_body(
            json!({
                "type": "object",
                "required": ["providerId"],
                "properties": {
                    "providerId": { "type": "string" },
                    "label": { "type": "string" },
                    "accountId": { "type": "string", "minLength": 1 },
                    "callbackMode": { "type": "string", "enum": ["loopback", "manual_code"] }
                }
            }),
            true,
        )),
        ok_resp("200", "OAuth session info", sref("OAuthStartView")),
        std_errs,
    );
    add_op(
        "/v1/accounts/login/oauth/{sid}",
        "get",
        "Poll OAuth login session",
        true,
        vec![path_param("sid", "OAuth session ID")],
        None,
        ok_resp("200", "OAuth session status", sref("OAuthPollView")),
        &[("404", "Session not found"), ("410", "Session expired")],
    );
    add_op(
        "/v1/accounts/login/oauth/{sid}/finish",
        "post",
        "Finish manual_code OAuth session",
        true,
        vec![path_param("sid", "OAuth session ID")],
        Some(req_body(
            json!({
                "type": "object",
                "required": ["codeOrRedirectUrl"],
                "properties": { "codeOrRedirectUrl": { "type": "string" } }
            }),
            true,
        )),
        ok_resp("200", "Authenticated account", sref("AccountView")),
        std_errs,
    );
    add_op(
        "/v1/accounts/login/{kind}/{sid}",
        "delete",
        "Cancel active QR or OAuth login session",
        true,
        vec![
            json!({
                "name": "kind",
                "in": "path",
                "required": true,
                "description": "Session kind",
                "schema": { "type": "string", "enum": ["qr", "oauth"] }
            }),
            path_param("sid", "Login session ID"),
        ],
        None,
        ok_resp(
            "200",
            "Cancelled session",
            json!({
                "type": "object",
                "required": ["cancelledSessionId"],
                "properties": { "cancelledSessionId": { "type": "string" } }
            }),
        ),
        std_errs,
    );
    add_op(
        "/v1/accounts/{id}/check",
        "post",
        "Check account validity and space",
        true,
        vec![path_param("id", "Account ID")],
        None,
        ok_resp("200", "Checked account", sref("AccountView")),
        &[("404", "Account not found")],
    );
    add_op(
        "/v1/accounts/{id}/default",
        "patch",
        "Set default account for provider",
        true,
        vec![path_param("id", "Account ID")],
        None,
        ok_resp("200", "Updated account", sref("AccountView")),
        &[("404", "Account not found")],
    );
    add_op(
        "/v1/accounts/{id}/staging-policy",
        "patch",
        "Set autoAllowStaging policy",
        true,
        vec![path_param("id", "Account ID")],
        Some(req_body(
            json!({
                "type": "object",
                "required": ["autoAllowStaging"],
                "properties": { "autoAllowStaging": { "type": "boolean" } }
            }),
            true,
        )),
        ok_resp("200", "Updated account", sref("AccountView")),
        std_errs,
    );
    add_op(
        "/v1/accounts/{id}",
        "delete",
        "Settle staging and remove account",
        true,
        vec![path_param("id", "Account ID")],
        None,
        ok_resp("200", "Account removal result", sref("AccountRemoveResult")),
        std_errs,
    );
    add_op(
        "/v1/staging-notices",
        "get",
        "List paginated cloud staging notices",
        true,
        vec![
            query_param(
                "status",
                "Filter by StagingNoticeStatus",
                sref("StagingNoticeStatus"),
            ),
            query_param(
                "providerId",
                "Filter by providerId",
                json!({ "type": "string" }),
            ),
            query_param(
                "accountId",
                "Filter by accountId",
                json!({ "type": "string" }),
            ),
            query_param("cursor", "Pagination cursor", json!({ "type": "string" })),
            query_param(
                "limit",
                "Page size (1..=200)",
                json!({ "type": "integer", "minimum": 1, "maximum": 200 }),
            ),
        ],
        None,
        ok_resp("200", "Staging notices page", sref("StagingListView")),
        bad_arg_errs,
    );
    add_op(
        "/v1/staging-notices/{id}/acknowledge",
        "post",
        "Acknowledge staging notice",
        true,
        vec![path_param("id", "Staging notice ID")],
        None,
        ok_resp("200", "Updated staging notice", sref("StagingNoticeView")),
        &[("404", "Notice not found")],
    );
    add_op(
        "/v1/captchas",
        "get",
        "List active captcha challenges",
        true,
        vec![],
        None,
        ok_resp(
            "200",
            "Active captcha list",
            json!({
                "type": "object",
                "required": ["items"],
                "properties": {
                    "items": { "type": "array", "items": sref("CaptchaChallengeView") }
                }
            }),
        ),
        &[],
    );
    add_op(
        "/v1/captchas/{cid}/submit",
        "post",
        "Submit captcha answer",
        true,
        vec![path_param("cid", "Captcha challenge ID")],
        Some(req_body(sref("CaptchaSubmitPayload"), true)),
        ok_resp("200", "Captcha submit result", sref("CaptchaSubmitResult")),
        std_errs,
    );
    add_op(
        "/v1/captchas/{cid}/refresh",
        "post",
        "Refresh captcha image",
        true,
        vec![path_param("cid", "Captcha challenge ID")],
        None,
        ok_resp("200", "Refreshed captcha", sref("CaptchaChallengeView")),
        std_errs,
    );
    add_op(
        "/v1/captchas/{cid}/cancel",
        "post",
        "Cancel captcha challenge (task -> paused)",
        true,
        vec![path_param("cid", "Captcha challenge ID")],
        None,
        ok_resp("200", "Updated task", sref("TaskView")),
        std_errs,
    );

    if let Some(schemas) = root
        .get_mut("components")
        .and_then(|c| c.get_mut("schemas"))
        .and_then(Value::as_object_mut)
    {
        if let Some(create_schema) = schemas
            .get_mut("CreateTaskRequest")
            .and_then(Value::as_object_mut)
        {
            create_schema.insert(
                "oneOf".to_string(),
                json!([
                    {
                        "required": ["url"],
                        "not": { "anyOf": [{ "required": ["torrentFilePath"] }, { "required": ["shareSessionId"] }, { "required": ["inspectToken"] }] }
                    },
                    {
                        "required": ["torrentFilePath"],
                        "not": { "anyOf": [{ "required": ["url"] }, { "required": ["shareSessionId"] }, { "required": ["inspectToken"] }] }
                    },
                    {
                        "required": ["shareSessionId"],
                        "not": { "anyOf": [{ "required": ["url"] }, { "required": ["torrentFilePath"] }, { "required": ["inspectToken"] }] }
                    },
                    {
                        "required": ["inspectToken"],
                        "not": { "anyOf": [{ "required": ["url"] }, { "required": ["torrentFilePath"] }, { "required": ["shareSessionId"] }] }
                    }
                ]),
            );
            if let Some(props) = create_schema
                .get_mut("properties")
                .and_then(Value::as_object_mut)
            {
                for field in ["url", "torrentFilePath", "shareSessionId", "inspectToken"] {
                    if let Some(prop) = props.get_mut(field).and_then(Value::as_object_mut) {
                        prop.insert("minLength".to_string(), json!(1));
                    }
                }
            }
        }
        if let Some(detect_schema) = schemas
            .get_mut("DetectRequest")
            .and_then(Value::as_object_mut)
        {
            detect_schema.insert(
                "anyOf".to_string(),
                json!([
                    {
                        "required": ["urls"],
                        "properties": { "urls": { "type": "array", "minItems": 1, "items": { "type": "string", "minLength": 1 } } }
                    },
                    {
                        "required": ["text"],
                        "properties": { "text": { "type": "string", "minLength": 1 } }
                    }
                ]),
            );
            if let Some(props) = detect_schema
                .get_mut("properties")
                .and_then(Value::as_object_mut)
            {
                if let Some(text_prop) = props.get_mut("text").and_then(Value::as_object_mut) {
                    text_prop.insert("minLength".to_string(), json!(1));
                }
                if let Some(items) = props
                    .get_mut("urls")
                    .and_then(Value::as_object_mut)
                    .and_then(|u| u.get_mut("items"))
                    .and_then(Value::as_object_mut)
                {
                    items.insert("minLength".to_string(), json!(1));
                }
            }
        }
        if let Some(fp_props) = schemas
            .get_mut("FileProgressItem")
            .and_then(Value::as_object_mut)
            .and_then(|s| s.get_mut("properties"))
            .and_then(Value::as_object_mut)
        {
            fp_props.insert(
                "totalBytes".to_string(),
                json!({ "type": ["integer", "null"], "format": "int64", "minimum": 0 }),
            );
        }
    }

    root.insert("paths".to_string(), Value::Object(paths_map));
    Value::Object(root)
}
