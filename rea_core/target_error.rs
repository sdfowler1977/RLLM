//! Structured target errors.
//!
//! One error type carries the refusal code, the retry hint and the exact budget
//! control to adjust, and renders the `{"error":{...}}` envelope the crate's
//! admission module already emits, so one refusal crosses the CLI and MCP
//! boundaries without a second spelling.

use crate::Json;

/// The call must not be repeated unchanged.
pub const RETRY_NONE: &str = "none";
/// The call may be repeated once the named condition clears.
pub const RETRY_BACKOFF: &str = "backoff";
/// The call may be repeated after the selected target changes.
pub const RETRY_AFTER_CHANGE: &str = "after_change";

/// The adjustable control a budget refusal points at.
///
/// `kind` is the control's owner: a `setting` the runtime registry adjusts, a
/// `parameter` the caller supplies with the call, or an `environment` variable
/// the process reads. `name` is the exact name to change and `required_value`
/// is the smallest value that lets the call through.
#[derive(Debug)]
pub struct BudgetControl {
    pub kind: &'static str,
    pub name: String,
    pub environment: Option<String>,
    pub effective_value: u64,
    pub unit: String,
    pub minimum: u64,
    pub maximum: u64,
    pub default_value: u64,
    pub required_value: Option<u64>,
    pub source: &'static str,
    pub applies_at: &'static str,
    pub update_mode: &'static str,
}

/// A refusal that names what failed, whether a retry can help, and which
/// control to change.
#[derive(Debug)]
pub struct TargetError {
    pub code: String,
    pub category: String,
    pub message: String,
    pub retryable: bool,
    pub retry: String,
    pub remediation: String,
    pub recovery: Option<Json>,
    pub details: Option<Json>,
}

impl TargetError {
    /// A refusal that no retry can clear.
    pub fn refused(code: &str, category: &str, message: String, remediation: String) -> Self {
        Self {
            code: code.to_string(),
            category: category.to_string(),
            message,
            retryable: false,
            retry: RETRY_NONE.to_string(),
            remediation,
            recovery: None,
            details: None,
        }
    }

    /// A refusal that clears when the caller selects a different target.
    pub fn change_target(code: &str, category: &str, message: String, remediation: String) -> Self {
        let mut error = Self::refused(code, category, message, remediation);
        error.retry = RETRY_AFTER_CHANGE.to_string();
        error.retryable = true;
        error
    }

    /// A refusal raised when a budget is exhausted.
    ///
    /// The refusal names the control that was reached, the value it holds now,
    /// the smallest value that would let the call through, and the range the
    /// control accepts, so the caller can adjust one number and retry.
    pub fn budget_exhausted(operation: &str, control: BudgetControl, message: String) -> Self {
        let required = control.required_value.unwrap_or(control.effective_value + 1);
        let remediation = format!(
            "Raise {} to at least {required} {} (range {}..{}) and repeat the call.",
            control.name, control.unit, control.minimum, control.maximum
        );
        let recovery = crate::obj(vec![
            ("kind", Json::Str("adjust_budget".into())),
            ("operation", Json::Str(operation.to_string())),
            ("control", Json::Str(control.name.clone())),
            (
                "control_kind",
                Json::Str(control.kind.to_string()),
            ),
            ("scope", Json::Str("rea-runtime".into())),
            ("update_mode", Json::Str(control.update_mode.to_string())),
            ("applies_at", Json::Str(control.applies_at.to_string())),
            ("pending_restart", Json::Bool(false)),
            ("agent_editable", Json::Bool(true)),
        ]);
        let details = crate::obj(vec![
            (
                "retry_hint",
                Json::Str(RETRY_BACKOFF.to_string()),
            ),
            (
                "refusal",
                crate::obj(vec![
                    ("kind", Json::Str("adjustable_budget".into())),
                    ("operation", Json::Str(operation.to_string())),
                    ("control", Json::Str(control.name.clone())),
                    ("effective_value", Json::Num(control.effective_value.to_string())),
                    ("required_value", Json::Num(required.to_string())),
                    ("unit", Json::Str(control.unit.clone())),
                    ("default_value", Json::Num(control.default_value.to_string())),
                    (
                        "range",
                        crate::obj(vec![
                            ("minimum", Json::Num(control.minimum.to_string())),
                            ("maximum", Json::Num(control.maximum.to_string())),
                        ]),
                    ),
                ]),
            ),
            ("limit", limit_json(&control, required)),
        ]);
        Self {
            code: "adjustable_budget".into(),
            category: "budget".into(),
            message,
            retryable: true,
            retry: RETRY_BACKOFF.to_string(),
            remediation,
            recovery: Some(recovery),
            details: Some(details),
        }
    }

    /// The envelope the CLI and MCP surfaces carry.
    ///
    /// The refusal carries seven fields, because the transport keeps exactly
    /// those: the code, the category, the message, whether a retry can help,
    /// the remediation, the recovery and the details. The retry hint lives in
    /// the details, so it survives the transport unchanged.
    pub fn envelope(&self) -> Json {
        let mut error = vec![
            ("code", Json::Str(self.code.clone())),
            ("category", Json::Str(self.category.clone())),
            ("message", Json::Str(self.message.clone())),
            ("retryable", Json::Bool(self.retryable)),
            (
                "remediation",
                crate::obj(vec![("action", Json::Str(self.remediation.clone()))]),
            ),
        ];
        if let Some(recovery) = &self.recovery {
            error.push(("recovery", recovery.clone()));
        }
        if let Some(details) = &self.details {
            error.push(("details", details.clone()));
        } else {
            error.push((
                "details",
                crate::obj(vec![("retry_hint", Json::Str(self.retry.clone()))]),
            ));
        }
        crate::obj(vec![("error", crate::obj(error))])
    }

    /// The envelope as the text a refusal travels as.
    pub fn envelope_text(&self) -> String {
        self.envelope().string()
    }
}

fn limit_json(control: &BudgetControl, required: u64) -> Json {
    let mut fields = vec![
        ("control_kind", Json::Str(control.kind.to_string())),
        ("effective_value", Json::Num(control.effective_value.to_string())),
        ("required_value", Json::Num(required.to_string())),
        ("unit", Json::Str(control.unit.clone())),
        ("minimum", Json::Num(control.minimum.to_string())),
        ("maximum", Json::Num(control.maximum.to_string())),
        ("default_value", Json::Num(control.default_value.to_string())),
        ("source", Json::Str(control.source.to_string())),
        ("applies_at", Json::Str(control.applies_at.to_string())),
        ("scope", Json::Str("rea-runtime".into())),
        ("update_mode", Json::Str(control.update_mode.to_string())),
        ("pending_restart", Json::Bool(false)),
        ("agent_editable", Json::Bool(true)),
    ];
    match control.kind {
        "setting" => fields.push(("setting", Json::Str(control.name.clone()))),
        "parameter" => fields.push(("parameter", Json::Str(control.name.clone()))),
        _ => {}
    }
    if let Some(environment) = &control.environment {
        fields.push(("environment", Json::Str(environment.clone())));
    }
    crate::obj(fields)
}
