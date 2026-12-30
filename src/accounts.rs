//! Konten und Gruppen ansehen und ändern. Hier prüft iam als Datenbesitzer die
//! Berechtigung (AD-10).

use std::collections::BTreeSet;

use service_core::caller::{self, Denied};
use service_core::contracts::common::v1::principal::Kind;
use service_core::contracts::iam::v1::account_service_server::AccountService;
use service_core::contracts::iam::v1::{
    Account, CreateAccountRequest, CreateAccountResponse, CreateGroupRequest, CreateGroupResponse,
    CreateSetupLinkRequest, CreateSetupLinkResponse, Group, GroupSelection, ListAccountsRequest,
    ListAccountsResponse, ListGroupsRequest, ListGroupsResponse, ResetFactorsRequest,
    ResetFactorsResponse, SetupLink, UpdateAccountRequest, UpdateAccountResponse,
};
use service_core::contracts::{AccountStatus, Permission, Role};
use service_core::db;
use sqlx::{PgPool, Postgres, Transaction};
use tonic::{Request, Response, Status};
use uuid::Uuid;

use crate::audit::{self, Event};
use crate::auth::AuthError;
use crate::bootstrap::{lock_account, valid_user_name};
use crate::link::{self, Issued, SetupPage};

/// Höchstzahl je Abruf, Teil des Vertrags.
const MAX_LISTED: u32 = 100;
const MAX_NAME_CHARS: usize = 100;

/// Spalten eines Kontos `a` für [`Row`].
macro_rules! account_columns {
    () => {
        "a.id, a.user_name, a.display_name, a.status, a.role,
         ARRAY(SELECT m.group_id FROM iam.group_members m
               WHERE m.account_id = a.id ORDER BY m.group_id) AS group_ids,
         EXISTS (SELECT FROM iam.passkeys p WHERE p.account_id = a.id) AS has_passkey"
    };
}

#[derive(sqlx::FromRow)]
struct Row {
    id: Uuid,
    user_name: String,
    display_name: String,
    status: String,
    role: String,
    group_ids: Vec<Uuid>,
    has_passkey: bool,
}

impl From<Row> for Account {
    fn from(row: Row) -> Self {
        Self {
            id: row.id.to_string(),
            user_name: row.user_name,
            display_name: row.display_name,
            status: row.status,
            role: row.role,
            group_ids: row.group_ids.iter().map(Uuid::to_string).collect(),
            has_passkey: row.has_passkey,
        }
    }
}

/// Anzeige- und Gruppennamen.
fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_CHARS).contains(&name.chars().count())
        && name.trim() == name
        && !name.chars().any(char::is_control)
}

/// Jede Gruppe einmal, in fester Reihenfolge.
fn group_ids(ids: &[String]) -> Result<BTreeSet<Uuid>, AuthError> {
    ids.iter()
        .map(|id| Uuid::parse_str(id).map_err(|_| AuthError::Invalid))
        .collect()
}

fn role(name: &str) -> Result<Role, AuthError> {
    Role::from_name(name).ok_or(AuthError::Invalid)
}

/// Eine ID, die keine ist, sieht aus wie ein unbekanntes Konto.
fn account_id(id: &str) -> Result<Uuid, AuthError> {
    Uuid::parse_str(id).map_err(|_| AuthError::AccountNotFound)
}

async fn groups_exist(
    tx: &mut Transaction<'_, Postgres>,
    groups: &BTreeSet<Uuid>,
) -> Result<(), AuthError> {
    let ids: Vec<Uuid> = groups.iter().copied().collect();
    let found: i64 = sqlx::query_scalar("SELECT count(*) FROM iam.groups WHERE id = ANY($1)")
        .bind(ids)
        .fetch_one(&mut **tx)
        .await?;
    if usize::try_from(found) == Ok(groups.len()) {
        Ok(())
    } else {
        Err(AuthError::Invalid)
    }
}

async fn add_to_group(
    tx: &mut Transaction<'_, Postgres>,
    actor: Uuid,
    target: Uuid,
    group: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("INSERT INTO iam.group_members (account_id, group_id) VALUES ($1, $2)")
        .bind(target)
        .bind(group)
        .execute(&mut **tx)
        .await?;
    audit::record(tx, Event::GroupMemberAdded { target, group }, actor).await
}

async fn load(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<Account, sqlx::Error> {
    let row: Row = sqlx::query_as(concat!(
        "SELECT ",
        account_columns!(),
        " FROM iam.accounts a WHERE a.id = $1"
    ))
    .bind(id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(row.into())
}

/// Geheim: Der Link geht in die Antwort und sonst nirgends hin.
fn setup_link(page: &SetupPage, issued: &Issued) -> SetupLink {
    SetupLink {
        url: page.link(&issued.token),
        expires_at_micros: issued.expires_at_micros,
    }
}

#[derive(Clone)]
pub struct Accounts {
    pool: PgPool,
    setup_page: SetupPage,
}

impl Accounts {
    #[must_use]
    pub const fn new(pool: PgPool, setup_page: SetupPage) -> Self {
        Self { pool, setup_page }
    }

    /// Hält eine Ablehnung fest, bevor der Aufrufer davon erfährt. Sie hat keine Änderung,
    /// an die sie sich hängen könnte, deshalb eine eigene Transaktion.
    async fn deny(&self, denied: Denied) -> AuthError {
        let recorded = async {
            if let Some(account) = denied.account {
                let mut tx = db::begin(&self.pool).await?;
                audit::record(&mut tx, Event::ActionDenied(denied.permission), account).await?;
                tx.commit().await?;
            }
            Ok::<(), AuthError>(())
        };
        recorded.await.err().unwrap_or(AuthError::Denied(denied))
    }

    async fn require(&self, principal: &Kind, permission: Permission) -> Result<Uuid, AuthError> {
        match caller::permitted(principal, permission) {
            Ok(account) => Ok(account),
            Err(denied) => Err(self.deny(denied).await),
        }
    }

    /// Beginnt eine Änderung durch `actor`. Der Principal ist älter als diese Transaktion;
    /// Rolle und Status gelten deshalb nur, wenn sie hier unter der Sperre noch stimmen, und
    /// der Handelnde braucht noch eine Session: Das Zurücksetzen seiner Faktoren ändert weder
    /// Rolle noch Status. So kann von zwei Admins, die sich gegenseitig sperren oder
    /// zurücksetzen, nur einer gewinnen.
    async fn begin_change(
        &self,
        actor: Uuid,
        target: Option<Uuid>,
    ) -> Result<Transaction<'static, Postgres>, AuthError> {
        let permission = Permission::UserManage;
        let mut tx = db::begin(&self.pool).await?;
        for account in BTreeSet::from([actor, target.unwrap_or(actor)]) {
            lock_account(&mut tx, account).await?;
        }
        let current: Option<(String, String)> = sqlx::query_as(
            "SELECT role, status FROM iam.accounts a WHERE id = $1
               AND EXISTS (SELECT FROM iam.sessions s WHERE s.account_id = a.id)",
        )
        .bind(actor)
        .fetch_optional(&mut *tx)
        .await?;
        let role = match current {
            Some((role, status)) if status == AccountStatus::Active.as_str() => role,
            _ => return Err(AuthError::Unauthenticated),
        };
        if Role::from_name(&role).is_some_and(|r| r.permissions().contains(&permission)) {
            return Ok(tx);
        }
        tx.rollback().await?;
        let account = Some(actor);
        Err(self
            .deny(Denied {
                account,
                permission,
            })
            .await)
    }

    pub async fn list(
        &self,
        principal: &Kind,
        limit: u32,
        offset: u32,
    ) -> Result<ListAccountsResponse, AuthError> {
        self.require(principal, Permission::UserRead).await?;
        if !(1..=MAX_LISTED).contains(&limit) {
            return Err(AuthError::Rejected);
        }
        let mut tx = db::begin(&self.pool).await?;
        let total: i64 = sqlx::query_scalar("SELECT count(*) FROM iam.accounts")
            .fetch_one(&mut *tx)
            .await?;
        let rows: Vec<Row> = sqlx::query_as(concat!(
            "SELECT ",
            account_columns!(),
            " FROM iam.accounts a ORDER BY a.user_name LIMIT $1 OFFSET $2"
        ))
        .bind(i64::from(limit))
        .bind(i64::from(offset))
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(ListAccountsResponse {
            accounts: rows.into_iter().map(Into::into).collect(),
            total: total.unsigned_abs(),
        })
    }

    pub async fn create(
        &self,
        principal: &Kind,
        request: &CreateAccountRequest,
    ) -> Result<CreateAccountResponse, AuthError> {
        let actor = self.require(principal, Permission::UserManage).await?;
        if !valid_user_name(&request.user_name) || !valid_name(&request.display_name) {
            return Err(AuthError::Invalid);
        }
        let role = role(&request.role)?;
        let groups = group_ids(&request.group_ids)?;
        let mut tx = self.begin_change(actor, None).await?;
        groups_exist(&mut tx, &groups).await?;
        let target: Uuid = sqlx::query_scalar(
            "INSERT INTO iam.accounts (user_name, display_name, role) VALUES ($1, $2, $3)
             ON CONFLICT (user_name) DO NOTHING RETURNING id",
        )
        .bind(&request.user_name)
        .bind(&request.display_name)
        .bind(role.as_str())
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::UserNameTaken)?;
        audit::record(&mut tx, Event::AccountCreated { target, role }, actor).await?;
        for group in groups {
            add_to_group(&mut tx, actor, target, group).await?;
        }
        let issued = link::issue(&mut tx, target).await?;
        let account = load(&mut tx, target).await?;
        tx.commit().await?;
        Ok(CreateAccountResponse {
            account: Some(account),
            setup_link: Some(setup_link(&self.setup_page, &issued)),
        })
    }

    pub async fn update(
        &self,
        principal: &Kind,
        request: &UpdateAccountRequest,
    ) -> Result<UpdateAccountResponse, AuthError> {
        let actor = self.require(principal, Permission::UserManage).await?;
        let new_role = request.role.as_deref().map(role).transpose()?;
        let new_status = match request.status.as_deref() {
            Some(name) => Some(AccountStatus::from_name(name).ok_or(AuthError::Invalid)?),
            None => None,
        };
        let new_groups = match &request.groups {
            Some(GroupSelection { group_ids: ids }) => Some(group_ids(ids)?),
            None => None,
        };
        if new_role.is_none() && new_status.is_none() && new_groups.is_none() {
            return Err(AuthError::Invalid);
        }
        let target = account_id(&request.account_id)?;

        let mut tx = self.begin_change(actor, Some(target)).await?;
        let (role, status, first_admin): (String, String, bool) = sqlx::query_as(
            "SELECT role, status, is_bootstrap_admin FROM iam.accounts WHERE id = $1",
        )
        .bind(target)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::AccountNotFound)?;
        if let Some(groups) = &new_groups {
            groups_exist(&mut tx, groups).await?;
        }
        // Ab hier zählt nur, was sich wirklich ändert.
        let new_role = new_role.filter(|r| r.as_str() != role);
        let new_status = new_status.filter(|s| s.as_str() != status);
        let own = target == actor && (new_role.is_some() || new_status.is_some());
        // Der erste Admin ist schon Admin, jede andere Rolle wäre eine Herabstufung.
        if own || (first_admin && new_role.is_some_and(|r| r != Role::Admin)) {
            return Err(AuthError::ChangeNotAllowed);
        }
        if let Some(role) = new_role {
            sqlx::query("UPDATE iam.accounts SET role = $2 WHERE id = $1")
                .bind(target)
                .bind(role.as_str())
                .execute(&mut *tx)
                .await?;
            audit::record(&mut tx, Event::RoleChanged { target, role }, actor).await?;
        }
        if let Some(status) = new_status {
            change_status(&mut tx, target, status).await?;
            audit::record(&mut tx, Event::StatusChanged { target, status }, actor).await?;
        }
        if let Some(groups) = new_groups {
            change_groups(&mut tx, actor, target, &groups).await?;
        }
        let account = load(&mut tx, target).await?;
        tx.commit().await?;
        Ok(UpdateAccountResponse {
            account: Some(account),
        })
    }

    pub async fn renew_link(&self, principal: &Kind, id: &str) -> Result<SetupLink, AuthError> {
        let actor = self.require(principal, Permission::UserManage).await?;
        let target = account_id(id)?;
        let mut tx = self.begin_change(actor, Some(target)).await?;
        let status: String = sqlx::query_scalar("SELECT status FROM iam.accounts WHERE id = $1")
            .bind(target)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(AuthError::AccountNotFound)?;
        if status != AccountStatus::Active.as_str() || link::has_passkey(&mut tx, target).await? {
            return Err(AuthError::ChangeNotAllowed);
        }
        let issued = link::issue(&mut tx, target).await?;
        audit::record(&mut tx, Event::SetupLinkIssued { target }, actor).await?;
        tx.commit().await?;
        Ok(setup_link(&self.setup_page, &issued))
    }

    /// Löscht alle Faktoren und Sessions des Kontos; ein aktives bekommt einen neuen Link.
    /// Anmeldung und Einrichtung laufen unter derselben Sperre: Sie sind entweder schon
    /// fertig, dann fällt hier, was sie hinterlassen haben, oder sie finden nichts mehr vor.
    pub async fn reset_factors(
        &self,
        principal: &Kind,
        id: &str,
    ) -> Result<ResetFactorsResponse, AuthError> {
        let actor = self.require(principal, Permission::UserManage).await?;
        let target = account_id(id)?;
        let mut tx = self.begin_change(actor, Some(target)).await?;
        let status: String = sqlx::query_scalar("SELECT status FROM iam.accounts WHERE id = $1")
            .bind(target)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(AuthError::AccountNotFound)?;
        // Ohne Passkey gibt es nichts zurückzusetzen; ein zweiter Klick ließe sonst den
        // Link verfallen, den der Admin gerade weitergibt.
        if target == actor || !link::has_passkey(&mut tx, target).await? {
            return Err(AuthError::ChangeNotAllowed);
        }
        delete_factors(&mut tx, target).await?;
        audit::record(&mut tx, Event::FactorsReset { target }, actor).await?;
        let issued = if status == AccountStatus::Active.as_str() {
            let issued = link::issue(&mut tx, target).await?;
            audit::record(&mut tx, Event::SetupLinkIssued { target }, actor).await?;
            Some(issued)
        } else {
            link::revoke_open(&mut tx, target).await?;
            None
        };
        let account = load(&mut tx, target).await?;
        tx.commit().await?;
        Ok(ResetFactorsResponse {
            account: Some(account),
            setup_link: issued.map(|issued| setup_link(&self.setup_page, &issued)),
        })
    }

    pub async fn groups(
        &self,
        principal: &Kind,
        limit: u32,
        offset: u32,
    ) -> Result<ListGroupsResponse, AuthError> {
        self.require(principal, Permission::UserRead).await?;
        if !(1..=MAX_LISTED).contains(&limit) {
            return Err(AuthError::Rejected);
        }
        let mut tx = db::begin(&self.pool).await?;
        let total: i64 = sqlx::query_scalar("SELECT count(*) FROM iam.groups")
            .fetch_one(&mut *tx)
            .await?;
        let rows: Vec<(Uuid, String)> = sqlx::query_as(
            "SELECT id, name FROM iam.groups
             ORDER BY casefold(normalize(name, NFC) COLLATE pg_unicode_fast)
             LIMIT $1 OFFSET $2",
        )
        .bind(i64::from(limit))
        .bind(i64::from(offset))
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let groups = rows
            .into_iter()
            .map(|(id, name)| Group {
                id: id.to_string(),
                name,
            })
            .collect();
        Ok(ListGroupsResponse {
            groups,
            total: total.unsigned_abs(),
        })
    }

    pub async fn create_group(&self, principal: &Kind, name: &str) -> Result<Group, AuthError> {
        let actor = self.require(principal, Permission::UserManage).await?;
        if !valid_name(name) {
            return Err(AuthError::Invalid);
        }
        let mut tx = self.begin_change(actor, None).await?;
        let group: Uuid = sqlx::query_scalar(
            "INSERT INTO iam.groups (name) VALUES ($1) ON CONFLICT DO NOTHING RETURNING id",
        )
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(AuthError::GroupNameTaken)?;
        audit::record(&mut tx, Event::GroupCreated { group }, actor).await?;
        tx.commit().await?;
        Ok(Group {
            id: group.to_string(),
            name: name.to_owned(),
        })
    }
}

/// Verlangt vorher `lock_account`: Eine laufende Anmeldung ist entweder schon fertig, dann
/// fällt ihre Session hier, oder sie sieht danach den neuen Status.
async fn change_status(
    tx: &mut Transaction<'_, Postgres>,
    target: Uuid,
    status: AccountStatus,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE iam.accounts SET status = $2 WHERE id = $1")
        .bind(target)
        .bind(status.as_str())
        .execute(&mut **tx)
        .await?;
    if status == AccountStatus::Active {
        return Ok(());
    }
    link::revoke_open(tx, target).await?;
    delete_sessions(tx, target).await
}

/// Verlangt vorher `lock_account`. TOTP vor den Sessions wie beim Aufräumen, damit sich
/// beide nicht verklemmen.
async fn delete_factors(
    tx: &mut Transaction<'_, Postgres>,
    target: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM iam.passkeys WHERE account_id = $1")
        .bind(target)
        .execute(&mut **tx)
        .await?;
    // Auch ein offener Versuch.
    sqlx::query("DELETE FROM iam.totp WHERE account_id = $1")
        .bind(target)
        .execute(&mut **tx)
        .await?;
    delete_sessions(tx, target).await
}

/// Sortiert wie beim Aufräumen, damit sich beide nicht verklemmen.
async fn delete_sessions(
    tx: &mut Transaction<'_, Postgres>,
    target: Uuid,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "DELETE FROM iam.sessions WHERE id IN (
             SELECT id FROM iam.sessions WHERE account_id = $1 ORDER BY id FOR UPDATE)",
    )
    .bind(target)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn change_groups(
    tx: &mut Transaction<'_, Postgres>,
    actor: Uuid,
    target: Uuid,
    wanted: &BTreeSet<Uuid>,
) -> Result<(), sqlx::Error> {
    let current: Vec<Uuid> =
        sqlx::query_scalar("SELECT group_id FROM iam.group_members WHERE account_id = $1")
            .bind(target)
            .fetch_all(&mut **tx)
            .await?;
    let current = BTreeSet::from_iter(current);
    for &group in wanted.difference(&current) {
        add_to_group(tx, actor, target, group).await?;
    }
    for &group in current.difference(wanted) {
        sqlx::query("DELETE FROM iam.group_members WHERE account_id = $1 AND group_id = $2")
            .bind(target)
            .bind(group)
            .execute(&mut **tx)
            .await?;
        audit::record(tx, Event::GroupMemberRemoved { target, group }, actor).await?;
    }
    Ok(())
}

#[tonic::async_trait]
impl AccountService for Accounts {
    async fn list_accounts(
        &self,
        request: Request<ListAccountsRequest>,
    ) -> Result<Response<ListAccountsResponse>, Status> {
        let (_, extensions, request) = request.into_parts();
        let principal = caller::principal(&extensions, request.principal)?;
        let listed = self.list(&principal, request.limit, request.offset).await?;
        Ok(Response::new(listed))
    }

    async fn create_account(
        &self,
        request: Request<CreateAccountRequest>,
    ) -> Result<Response<CreateAccountResponse>, Status> {
        let (_, extensions, mut request) = request.into_parts();
        let principal = caller::principal(&extensions, request.principal.take())?;
        Ok(Response::new(self.create(&principal, &request).await?))
    }

    async fn update_account(
        &self,
        request: Request<UpdateAccountRequest>,
    ) -> Result<Response<UpdateAccountResponse>, Status> {
        let (_, extensions, mut request) = request.into_parts();
        let principal = caller::principal(&extensions, request.principal.take())?;
        Ok(Response::new(self.update(&principal, &request).await?))
    }

    async fn create_setup_link(
        &self,
        request: Request<CreateSetupLinkRequest>,
    ) -> Result<Response<CreateSetupLinkResponse>, Status> {
        let (_, extensions, request) = request.into_parts();
        let principal = caller::principal(&extensions, request.principal)?;
        let link = self.renew_link(&principal, &request.account_id).await?;
        Ok(Response::new(CreateSetupLinkResponse {
            setup_link: Some(link),
        }))
    }

    async fn reset_factors(
        &self,
        request: Request<ResetFactorsRequest>,
    ) -> Result<Response<ResetFactorsResponse>, Status> {
        let (_, extensions, request) = request.into_parts();
        let principal = caller::principal(&extensions, request.principal)?;
        let reset = self.reset_factors(&principal, &request.account_id).await?;
        Ok(Response::new(reset))
    }

    async fn list_groups(
        &self,
        request: Request<ListGroupsRequest>,
    ) -> Result<Response<ListGroupsResponse>, Status> {
        let (_, extensions, request) = request.into_parts();
        let principal = caller::principal(&extensions, request.principal)?;
        let listed = self
            .groups(&principal, request.limit, request.offset)
            .await?;
        Ok(Response::new(listed))
    }

    async fn create_group(
        &self,
        request: Request<CreateGroupRequest>,
    ) -> Result<Response<CreateGroupResponse>, Status> {
        let (_, extensions, request) = request.into_parts();
        let principal = caller::principal(&extensions, request.principal)?;
        let group = self.create_group(&principal, &request.name).await?;
        Ok(Response::new(CreateGroupResponse { group: Some(group) }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use service_core::contracts::common::v1::{Principal, UserPrincipal};
    use service_core::rejection;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tonic::Code;

    /// Ohne geprüften Aufrufer zählt der Principal nicht, und es ist keine Ablehnung des Kontos.
    #[tokio::test]
    async fn a_principal_from_elsewhere_counts_for_nothing() {
        let nowhere = PgConnectOptions::new_without_pgpass().host("/nirgends");
        let accounts = Accounts::new(
            PgPoolOptions::new().connect_lazy_with(nowhere),
            SetupPage::new("http://localhost").unwrap(),
        );
        let principal = || {
            Some(Principal {
                kind: Some(Kind::User(UserPrincipal {
                    user_id: Uuid::nil().to_string(),
                    group_ids: vec![],
                    permissions: vec!["user.read".into(), "user.manage".into()],
                })),
            })
        };
        let id = Uuid::nil().to_string();
        let refused = [
            accounts
                .list_accounts(Request::new(ListAccountsRequest {
                    principal: principal(),
                    limit: 1,
                    offset: 0,
                }))
                .await
                .map(drop),
            accounts
                .create_account(Request::new(CreateAccountRequest {
                    principal: principal(),
                    user_name: "eva".into(),
                    display_name: "Eva".into(),
                    role: "admin".into(),
                    group_ids: vec![],
                }))
                .await
                .map(drop),
            accounts
                .update_account(Request::new(UpdateAccountRequest {
                    principal: principal(),
                    account_id: id.clone(),
                    status: Some("locked".into()),
                    ..UpdateAccountRequest::default()
                }))
                .await
                .map(drop),
            accounts
                .create_setup_link(Request::new(CreateSetupLinkRequest {
                    principal: principal(),
                    account_id: id.clone(),
                }))
                .await
                .map(drop),
            AccountService::reset_factors(
                &accounts,
                Request::new(ResetFactorsRequest {
                    principal: principal(),
                    account_id: id,
                }),
            )
            .await
            .map(drop),
            accounts
                .list_groups(Request::new(ListGroupsRequest {
                    principal: principal(),
                    limit: 1,
                    offset: 0,
                }))
                .await
                .map(drop),
            AccountService::create_group(
                &accounts,
                Request::new(CreateGroupRequest {
                    principal: principal(),
                    name: "Familie".into(),
                }),
            )
            .await
            .map(drop),
        ];
        for result in refused {
            let status = result.unwrap_err();
            assert_eq!(status.code(), Code::PermissionDenied);
            assert_eq!(rejection::reason(&status), None);
        }
    }

    #[test]
    fn names_have_visible_edges_and_no_control_characters() {
        for name in ["E", "Eva Müller", "家族", &"ä".repeat(100)] {
            assert!(valid_name(name), "{name}");
        }
        for name in ["", " ", " Eva", "Eva ", "E\nva", "E\0va", &"ä".repeat(101)] {
            assert!(!valid_name(name), "{name:?}");
        }
    }
}
