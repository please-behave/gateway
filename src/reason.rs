use axum::{
    http::{HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};

const X_REASON: HeaderName = HeaderName::from_static("x-reason");

/// Every case in which the gateway itself answers with a status other than 2xx.
/// Together with [`Loss`] this is the one table of reason codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reason {
    InvalidJson,
    InvalidDocument,
    TargetUnregistered,
    CredentialMissing,
    CredentialMalformed,
    ApiKeyUnknown,
    OidcDisabled,
    OidcTokenMalformed,
    OidcSigningKeyUnknown,
    OidcSignatureInvalid,
    OidcIssuerMismatch,
    OidcAudienceMismatch,
    OidcTokenExpired,
    OidcTokenNotYetValid,
    OidcRepositoryNotAllowed,
    OidcBranchMissing,
    OidcRequired,
    RepositoryMismatch,
    SourceMismatch,
    ExecutionPointNotAllowed,
    NotFound,
    MethodNotAllowed,
    RequestTimeout,
    ReleaseConflict,
    BodyTooLarge,
    RateLimited,
    InternalError,
    LedgerUnexpectedResponse,
    LedgerUnreachable,
    SigningKeysUnavailable,
    LedgerTimeout,
}

impl Reason {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::InvalidJson => "invalid_json",
            Self::InvalidDocument => "invalid_document",
            Self::TargetUnregistered => "target_unregistered",
            Self::CredentialMissing => "credential_missing",
            Self::CredentialMalformed => "credential_malformed",
            Self::ApiKeyUnknown => "api_key_unknown",
            Self::OidcDisabled => "oidc_disabled",
            Self::OidcTokenMalformed => "oidc_token_malformed",
            Self::OidcSigningKeyUnknown => "oidc_signing_key_unknown",
            Self::OidcSignatureInvalid => "oidc_signature_invalid",
            Self::OidcIssuerMismatch => "oidc_issuer_mismatch",
            Self::OidcAudienceMismatch => "oidc_audience_mismatch",
            Self::OidcTokenExpired => "oidc_token_expired",
            Self::OidcTokenNotYetValid => "oidc_token_not_yet_valid",
            Self::OidcRepositoryNotAllowed => "oidc_repository_not_allowed",
            Self::OidcBranchMissing => "oidc_branch_missing",
            Self::OidcRequired => "oidc_required",
            Self::RepositoryMismatch => "repository_mismatch",
            Self::SourceMismatch => "source_mismatch",
            Self::ExecutionPointNotAllowed => "execution_point_not_allowed",
            Self::NotFound => "not_found",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::RequestTimeout => "request_timeout",
            Self::ReleaseConflict => "release_conflict",
            Self::BodyTooLarge => "body_too_large",
            Self::RateLimited => "rate_limited",
            Self::InternalError => "internal_error",
            Self::LedgerUnexpectedResponse => "ledger_unexpected_response",
            Self::LedgerUnreachable => "ledger_unreachable",
            Self::SigningKeysUnavailable => "signing_keys_unavailable",
            Self::LedgerTimeout => "ledger_timeout",
        }
    }

    pub(crate) fn status(self) -> StatusCode {
        match self {
            Self::InvalidJson | Self::InvalidDocument | Self::TargetUnregistered => {
                StatusCode::BAD_REQUEST
            }
            Self::CredentialMissing
            | Self::CredentialMalformed
            | Self::ApiKeyUnknown
            | Self::OidcDisabled
            | Self::OidcTokenMalformed
            | Self::OidcSigningKeyUnknown
            | Self::OidcSignatureInvalid
            | Self::OidcIssuerMismatch
            | Self::OidcAudienceMismatch
            | Self::OidcTokenExpired
            | Self::OidcTokenNotYetValid
            | Self::OidcRepositoryNotAllowed
            | Self::OidcBranchMissing => StatusCode::UNAUTHORIZED,
            Self::OidcRequired
            | Self::RepositoryMismatch
            | Self::SourceMismatch
            | Self::ExecutionPointNotAllowed => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            Self::RequestTimeout => StatusCode::REQUEST_TIMEOUT,
            Self::ReleaseConflict => StatusCode::CONFLICT,
            Self::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Self::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
            Self::LedgerUnexpectedResponse => StatusCode::BAD_GATEWAY,
            Self::LedgerUnreachable | Self::SigningKeysUnavailable => {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::LedgerTimeout => StatusCode::GATEWAY_TIMEOUT,
        }
    }

    /// The reason of a response that a layer or the router produced without one.
    pub(crate) fn for_status(status: StatusCode) -> Option<Self> {
        match status {
            StatusCode::NOT_FOUND => Some(Self::NotFound),
            StatusCode::METHOD_NOT_ALLOWED => Some(Self::MethodNotAllowed),
            StatusCode::REQUEST_TIMEOUT => Some(Self::RequestTimeout),
            StatusCode::PAYLOAD_TOO_LARGE => Some(Self::BodyTooLarge),
            StatusCode::INTERNAL_SERVER_ERROR => Some(Self::InternalError),
            _ => None,
        }
    }

    /// The reason of a request body that could not be read.
    pub(crate) fn for_unreadable_body(status: StatusCode) -> Self {
        Self::for_status(status).unwrap_or(Self::InvalidJson)
    }

    /// A 401 stays without the header so that credentials cannot be probed.
    pub(crate) fn mark(self, response: &mut Response) {
        response.extensions_mut().insert(self);
        if self.status() != StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(X_REASON, HeaderValue::from_static(self.code()));
        }
    }
}

/// Every case in which the gateway gives up a delivery that it answered with `202`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Loss {
    Expired,
    Refused,
    GatewayStopped,
}

impl Loss {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Expired => "delivery_expired",
            Self::Refused => "delivery_refused",
            Self::GatewayStopped => "gateway_stopped",
        }
    }
}

impl IntoResponse for Reason {
    fn into_response(self) -> Response {
        let mut response = self.status().into_response();
        self.mark(&mut response);
        response
    }
}

#[cfg(test)]
mod tests {
    //! @verifies REQ-0022

    use std::collections::BTreeSet;

    use super::*;

    const ALL: [Reason; 31] = [
        Reason::InvalidJson,
        Reason::InvalidDocument,
        Reason::TargetUnregistered,
        Reason::CredentialMissing,
        Reason::CredentialMalformed,
        Reason::ApiKeyUnknown,
        Reason::OidcDisabled,
        Reason::OidcTokenMalformed,
        Reason::OidcSigningKeyUnknown,
        Reason::OidcSignatureInvalid,
        Reason::OidcIssuerMismatch,
        Reason::OidcAudienceMismatch,
        Reason::OidcTokenExpired,
        Reason::OidcTokenNotYetValid,
        Reason::OidcRepositoryNotAllowed,
        Reason::OidcBranchMissing,
        Reason::OidcRequired,
        Reason::RepositoryMismatch,
        Reason::SourceMismatch,
        Reason::ExecutionPointNotAllowed,
        Reason::NotFound,
        Reason::MethodNotAllowed,
        Reason::RequestTimeout,
        Reason::ReleaseConflict,
        Reason::BodyTooLarge,
        Reason::RateLimited,
        Reason::InternalError,
        Reason::LedgerUnexpectedResponse,
        Reason::LedgerUnreachable,
        Reason::SigningKeysUnavailable,
        Reason::LedgerTimeout,
    ];

    #[test]
    fn codes_are_unique_identifiers_and_responses_carry_them_except_for_401() {
        let mut codes = BTreeSet::new();
        let losses = [Loss::Expired, Loss::Refused, Loss::GatewayStopped].map(Loss::code);
        for code in ALL.map(Reason::code).into_iter().chain(losses) {
            assert!(codes.insert(code), "{code} is reused");
            assert!(code.len() <= 64 && code.starts_with(|first: char| first.is_ascii_lowercase()));
            assert!(
                code.bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
            );
        }
        for reason in ALL {
            let code = reason.code();
            let response = reason.into_response();
            assert_eq!(response.status(), reason.status());
            let header = response.headers().get(&X_REASON);
            if reason.status() == StatusCode::UNAUTHORIZED {
                assert!(header.is_none());
            } else {
                assert_eq!(header.map(HeaderValue::as_bytes), Some(code.as_bytes()));
            }
        }
    }
}
