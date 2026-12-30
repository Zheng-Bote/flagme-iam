//! gRPC-Schicht: übersetzt nur zwischen Vertrag und [`Auth`].

use service_core::contracts::Role;
use service_core::contracts::common::v1::{ErrorReason, Principal, UserPrincipal, principal::Kind};
use service_core::contracts::iam::v1::auth_service_server::AuthService;
use service_core::contracts::iam::v1::{
    FinishLoginRequest, FinishLoginResponse, FinishSetupRequest, FinishSetupResponse,
    FinishTotpSetupRequest, FinishTotpSetupResponse, LoginWithTotpRequest, LoginWithTotpResponse,
    LogoutRequest, LogoutResponse, ResolveSessionRequest, ResolveSessionResponse,
    StartLoginRequest, StartLoginResponse, StartSetupRequest, StartSetupResponse,
    StartTotpSetupRequest, StartTotpSetupResponse,
};
use service_core::rejection;
use tonic::{Code, Request, Response, Status};
use uuid::Uuid;

use crate::auth::{Account, Auth, AuthError};

pub struct AuthApi(pub Auth);

impl From<AuthError> for Status {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::LinkInvalid => rejection::status(
                Code::NotFound,
                ErrorReason::SetupLinkInvalid,
                "Einrichtungslink ungültig",
            ),
            // Ohne Grund: Beim Beginnen gibt es nichts, was der Nutzer falsch machen kann.
            AuthError::Rejected => Self::invalid_argument("abgewiesen"),
            AuthError::Unauthenticated => rejection::status(
                Code::Unauthenticated,
                ErrorReason::SessionInvalid,
                "keine gültige Session",
            ),
            AuthError::Invalid => rejection::status(
                Code::InvalidArgument,
                ErrorReason::InputInvalid,
                "Eingabe ungültig",
            ),
            AuthError::AccountNotFound => rejection::status(
                Code::NotFound,
                ErrorReason::AccountNotFound,
                "Konto unbekannt",
            ),
            AuthError::UserNameTaken => rejection::status(
                Code::AlreadyExists,
                ErrorReason::UserNameTaken,
                "Benutzername vergeben",
            ),
            AuthError::GroupNameTaken => rejection::status(
                Code::AlreadyExists,
                ErrorReason::GroupNameTaken,
                "Gruppenname vergeben",
            ),
            AuthError::ChangeNotAllowed => rejection::status(
                Code::FailedPrecondition,
                ErrorReason::ChangeNotAllowed,
                "Änderung nicht erlaubt",
            ),
            AuthError::TotpCodeInvalid => rejection::status(
                Code::InvalidArgument,
                ErrorReason::TotpCodeInvalid,
                "Code falsch",
            ),
            AuthError::LoginTooOld => rejection::status(
                Code::FailedPrecondition,
                ErrorReason::LoginTooOld,
                "Anmeldung zu alt",
            ),
            AuthError::Denied(denied) => denied.into(),
            AuthError::Deadline => {
                tracing::error!("Zeit abgelaufen");
                Self::deadline_exceeded("Zeit abgelaufen")
            }
            AuthError::Database(_) | AuthError::Webauthn(_) if error.is_outage() => {
                tracing::error!(%error, "Abhängigkeit nicht verfügbar");
                Self::unavailable("nicht verfügbar")
            }
            AuthError::Database(_)
            | AuthError::Webauthn(_)
            | AuthError::Random(_)
            | AuthError::Secret(_)
            | AuthError::TotpUnusable => {
                tracing::error!(%error, "interner Fehler");
                Self::internal("interner Fehler")
            }
        }
    }
}

/// Abweisung beim Abschließen, mit dem Grund dieses Schritts.
fn finishing(reason: ErrorReason) -> impl Fn(AuthError) -> Status {
    move |error| match error {
        AuthError::Rejected => rejection::status(Code::InvalidArgument, reason, "abgewiesen"),
        error => error.into(),
    }
}

fn principal(account: Account) -> Principal {
    Principal {
        kind: Some(Kind::User(UserPrincipal {
            user_id: account.id.to_string(),
            group_ids: account.groups.iter().map(Uuid::to_string).collect(),
            permissions: account
                .role
                .map_or(&[][..], Role::permissions)
                .iter()
                .map(|p| p.as_str().to_owned())
                .collect(),
        })),
    }
}

fn ceremony_id(id: &str) -> Result<Uuid, AuthError> {
    Uuid::parse_str(id).map_err(|_| AuthError::Rejected)
}

#[tonic::async_trait]
impl AuthService for AuthApi {
    async fn start_setup(
        &self,
        request: Request<StartSetupRequest>,
    ) -> Result<Response<StartSetupResponse>, Status> {
        let ceremony = self.0.start_setup(&request.into_inner().link_token).await?;
        Ok(Response::new(StartSetupResponse {
            ceremony_id: ceremony.id.to_string(),
            options_json: ceremony.options_json,
        }))
    }

    async fn finish_setup(
        &self,
        request: Request<FinishSetupRequest>,
    ) -> Result<Response<FinishSetupResponse>, Status> {
        let request = request.into_inner();
        let rejected = finishing(ErrorReason::SetupRejected);
        let id = ceremony_id(&request.ceremony_id).map_err(&rejected)?;
        let signed_in = self
            .0
            .finish_setup(id, request.response_json)
            .await
            .map_err(&rejected)?;
        Ok(Response::new(FinishSetupResponse {
            has_totp: signed_in.account.has_totp,
            principal: Some(principal(signed_in.account)),
            session_token: signed_in.session.expose().to_owned(),
        }))
    }

    async fn start_login(
        &self,
        _request: Request<StartLoginRequest>,
    ) -> Result<Response<StartLoginResponse>, Status> {
        let ceremony = self.0.start_login().await?;
        Ok(Response::new(StartLoginResponse {
            ceremony_id: ceremony.id.to_string(),
            options_json: ceremony.options_json,
        }))
    }

    async fn finish_login(
        &self,
        request: Request<FinishLoginRequest>,
    ) -> Result<Response<FinishLoginResponse>, Status> {
        let request = request.into_inner();
        let rejected = finishing(ErrorReason::LoginRejected);
        let id = ceremony_id(&request.ceremony_id).map_err(&rejected)?;
        let signed_in = self
            .0
            .finish_login(id, request.response_json)
            .await
            .map_err(&rejected)?;
        Ok(Response::new(FinishLoginResponse {
            has_totp: signed_in.account.has_totp,
            principal: Some(principal(signed_in.account)),
            session_token: signed_in.session.expose().to_owned(),
        }))
    }

    async fn resolve_session(
        &self,
        request: Request<ResolveSessionRequest>,
    ) -> Result<Response<ResolveSessionResponse>, Status> {
        let account = self
            .0
            .resolve_session(&request.into_inner().session_token)
            .await?;
        Ok(Response::new(ResolveSessionResponse {
            has_totp: account.has_totp,
            principal: Some(principal(account)),
        }))
    }

    async fn logout(
        &self,
        request: Request<LogoutRequest>,
    ) -> Result<Response<LogoutResponse>, Status> {
        self.0.logout(&request.into_inner().session_token).await?;
        Ok(Response::new(LogoutResponse {}))
    }

    async fn start_totp_setup(
        &self,
        request: Request<StartTotpSetupRequest>,
    ) -> Result<Response<StartTotpSetupResponse>, Status> {
        let setup = self
            .0
            .start_totp(&request.into_inner().session_token)
            .await?;
        Ok(Response::new(StartTotpSetupResponse {
            secret: setup.secret.as_str().to_owned(),
            qr_rows: setup.qr_rows,
        }))
    }

    async fn finish_totp_setup(
        &self,
        request: Request<FinishTotpSetupRequest>,
    ) -> Result<Response<FinishTotpSetupResponse>, Status> {
        let request = request.into_inner();
        self.0
            .finish_totp(&request.session_token, &request.code)
            .await?;
        Ok(Response::new(FinishTotpSetupResponse {}))
    }

    async fn login_with_totp(
        &self,
        request: Request<LoginWithTotpRequest>,
    ) -> Result<Response<LoginWithTotpResponse>, Status> {
        let request = request.into_inner();
        let signed_in = self
            .0
            .login_with_totp(&request.user_name, &request.code)
            .await
            .map_err(finishing(ErrorReason::LoginRejected))?;
        Ok(Response::new(LoginWithTotpResponse {
            has_totp: signed_in.account.has_totp,
            principal: Some(principal(signed_in.account)),
            session_token: signed_in.session.expose().to_owned(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use service_core::caller::Denied;
    use service_core::contracts::Permission;
    use service_core::db::DbError;
    use service_core::secrets::SecretError;

    #[test]
    fn only_outages_are_retryable() {
        let database = |code: &str| AuthError::from(DbError::from_sqlstate(Some(code)));
        for (error, expected) in [
            (AuthError::from(DbError::Timeout), Code::Unavailable),
            (database("57P01"), Code::Unavailable),
            (webauthn(Code::Unavailable), Code::Unavailable),
            (webauthn(Code::Cancelled), Code::Unavailable),
            // Fehlende Rechte, fehlende Tabelle, Defekt oder Verbot in webauthn.
            (database("42501"), Code::Internal),
            (database("42P01"), Code::Internal),
            (webauthn(Code::Internal), Code::Internal),
            (webauthn(Code::PermissionDenied), Code::Internal),
        ] {
            assert_eq!(Status::from(error).code(), expected);
        }
    }

    fn webauthn(code: Code) -> AuthError {
        Status::new(code, "x").into()
    }

    #[test]
    fn the_principal_carries_the_permissions_of_the_role() {
        for (role, expected) in [
            (Some(Role::Admin), Role::Admin.permissions()),
            (Some(Role::Editor), Role::Editor.permissions()),
            (Some(Role::Viewer), &[][..]),
            (None, &[][..]),
        ] {
            let (id, group) = (Uuid::from_u128(1), Uuid::from_u128(2));
            let account = Account {
                id,
                role,
                groups: vec![group],
                has_totp: false,
            };
            let Some(Kind::User(user)) = principal(account).kind else {
                panic!("kein Konto");
            };
            assert_eq!(user.group_ids, [group.to_string()]);
            assert_eq!(user.user_id, id.to_string());
            let names: Vec<&str> = expected.iter().map(|p| p.as_str()).collect();
            assert_eq!(user.permissions, names, "{role:?}");
        }
    }

    #[test]
    fn expired_time_stays_a_deadline() {
        // 57014: `statement_timeout` hat die Abfrage abgebrochen.
        let database = AuthError::from(DbError::from_sqlstate(Some("57014")));
        for error in [database, webauthn(Code::DeadlineExceeded)] {
            assert_eq!(Status::from(error).code(), Code::DeadlineExceeded);
        }
    }

    #[test]
    fn rejections_name_their_reason() {
        let rejected = |reason| finishing(reason)(AuthError::Rejected);
        for (status, code, reason) in [
            (
                AuthError::LinkInvalid.into(),
                Code::NotFound,
                Some(ErrorReason::SetupLinkInvalid),
            ),
            (
                AuthError::Unauthenticated.into(),
                Code::Unauthenticated,
                Some(ErrorReason::SessionInvalid),
            ),
            (
                rejected(ErrorReason::SetupRejected),
                Code::InvalidArgument,
                Some(ErrorReason::SetupRejected),
            ),
            (
                rejected(ErrorReason::LoginRejected),
                Code::InvalidArgument,
                Some(ErrorReason::LoginRejected),
            ),
            (
                AuthError::Denied(Denied {
                    account: None,
                    permission: Permission::UserRead,
                })
                .into(),
                Code::PermissionDenied,
                Some(ErrorReason::PermissionMissing),
            ),
            (
                AuthError::Invalid.into(),
                Code::InvalidArgument,
                Some(ErrorReason::InputInvalid),
            ),
            (
                AuthError::AccountNotFound.into(),
                Code::NotFound,
                Some(ErrorReason::AccountNotFound),
            ),
            (
                AuthError::UserNameTaken.into(),
                Code::AlreadyExists,
                Some(ErrorReason::UserNameTaken),
            ),
            (
                AuthError::GroupNameTaken.into(),
                Code::AlreadyExists,
                Some(ErrorReason::GroupNameTaken),
            ),
            (
                AuthError::ChangeNotAllowed.into(),
                Code::FailedPrecondition,
                Some(ErrorReason::ChangeNotAllowed),
            ),
            (
                AuthError::TotpCodeInvalid.into(),
                Code::InvalidArgument,
                Some(ErrorReason::TotpCodeInvalid),
            ),
            (
                AuthError::LoginTooOld.into(),
                Code::FailedPrecondition,
                Some(ErrorReason::LoginTooOld),
            ),
            (
                AuthError::Secret(SecretError::WrongKeyId).into(),
                Code::Internal,
                None,
            ),
            (AuthError::TotpUnusable.into(), Code::Internal, None),
            // Ausfall und abgewiesener Beginn sind keine fachlichen Ablehnungen.
            (webauthn(Code::Unavailable).into(), Code::Unavailable, None),
            (AuthError::Rejected.into(), Code::InvalidArgument, None),
        ] {
            assert_eq!(status.code(), code);
            assert_eq!(rejection::reason(&status), reason);
        }
    }
}
