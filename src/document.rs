//! Typed reads of a metadata document. Each names the bad field on failure;
//! the caller turns it into its own error.

use url::Url;

use crate::error::{DiscoveryField, Error};
use crate::http::{SchemeRule, parse_server_url};

pub(crate) type Object = serde_json::Map<String, serde_json::Value>;

/// The field that is missing or invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BadField(pub DiscoveryField);

pub(crate) fn required_string(body: &Object, field: DiscoveryField) -> Result<&str, BadField> {
    body.get(field.as_str())
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or(BadField(field))
}

pub(crate) fn required_url(
    body: &Object,
    field: DiscoveryField,
    rule: SchemeRule,
) -> Result<Url, BadField> {
    parse_server_url(required_string(body, field)?, rule, Error::EndpointInvalid)
        .map_err(|_| BadField(field))
}

pub(crate) fn optional_url(
    body: &Object,
    field: DiscoveryField,
    rule: SchemeRule,
) -> Result<Option<Url>, BadField> {
    match body.get(field.as_str()) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(_) => required_url(body, field, rule).map(Some),
    }
}

pub(crate) fn string_list(
    body: &Object,
    field: DiscoveryField,
) -> Result<Option<Vec<String>>, BadField> {
    match body.get(field.as_str()) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::Array(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .map(Some)
            .ok_or(BadField(field)),
        Some(_) => Err(BadField(field)),
    }
}

pub(crate) fn required_string_list(
    body: &Object,
    field: DiscoveryField,
) -> Result<Vec<String>, BadField> {
    string_list(body, field)?.ok_or(BadField(field))
}

/// A boolean that is `false` when absent.
pub(crate) fn flag(body: &Object, field: DiscoveryField) -> Result<bool, BadField> {
    match body.get(field.as_str()) {
        None | Some(serde_json::Value::Null) => Ok(false),
        Some(serde_json::Value::Bool(value)) => Ok(*value),
        Some(_) => Err(BadField(field)),
    }
}
