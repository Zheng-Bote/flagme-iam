//! gRPC-Schicht: übersetzt nur zwischen Vertrag und [`Auth`].

use service_core::contracts::common::v1::{Principal, UserPrincipal, principal::Kind};
use service_core::contracts::iam::v1::auth_service_server::AuthService;
use service_core::contracts::iam::v1::{
    FinishLoginRequest, FinishLoginResponse, FinishSetupRequest, FinishSetupResponse,
    LogoutRequest, LogoutResponse, ResolveSessionRequest, ResolveSessionResponse,
    StartLoginRequest, StartLoginResponse, StartSetupRequest, StartSetupResponse,
};
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::auth::{Auth, AuthError};

pub struct AuthApi(pub Auth);

impl From<AuthError> for Status {
    fn from(error: AuthError) -> Self {
        match error {
            AuthError::LinkInvalid => Self::not_found("Einrichtungslink ungültig"),
            AuthError::Rejected => Self::invalid_argument("abgewiesen"),
            AuthError::Unauthenticated => Self::unauthenticated("keine gültige Session"),
            AuthError::Database(_) | AuthError::Webauthn(_) if error.is_outage() => {
                tracing::error!(%error, "Abhängigkeit nicht verfügbar");
                Self::unavailable("nicht verfügbar")
            }
            AuthError::Database(_) | AuthError::Webauthn(_) | AuthError::Random(_) => {
                tracing::error!(%error, "interner Fehler");
                Self::internal("interner Fehler")
            }
        }
    }
}

fn principal(account: Uuid) -> Principal {
    Principal {
        // Gruppen und Berechtigungen folgen mit Story 6.
        kind: Some(Kind::User(UserPrincipal {
            user_id: account.to_string(),
            group_ids: vec![],
            permissions: vec![],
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
        let id = ceremony_id(&request.ceremony_id)?;
        let signed_in = self.0.finish_setup(id, request.response_json).await?;
        Ok(Response::new(FinishSetupResponse {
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
        let id = ceremony_id(&request.ceremony_id)?;
        let signed_in = self.0.finish_login(id, request.response_json).await?;
        Ok(Response::new(FinishLoginResponse {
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::ProbeError;
    use tonic::Code;

    #[test]
    fn only_outages_are_retryable() {
        let database = |code: &str| AuthError::Database(ProbeError::from_sqlstate(Some(code)));
        for (error, expected) in [
            (AuthError::Database(ProbeError::Timeout), Code::Unavailable),
            (database("57P01"), Code::Unavailable),
            (AuthError::Webauthn(Code::Unavailable), Code::Unavailable),
            (AuthError::Webauthn(Code::Cancelled), Code::Unavailable),
            // Fehlende Rechte, fehlende Tabelle, Defekt in webauthn.
            (database("42501"), Code::Internal),
            (database("42P01"), Code::Internal),
            (AuthError::Webauthn(Code::Internal), Code::Internal),
        ] {
            assert_eq!(Status::from(error).code(), expected);
        }
    }
}
