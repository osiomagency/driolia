use laravel::auth::events::LoggedIn;
use laravel::auth::{Authenticatable, RememberToken, TwoFactorCredentials};
use laravel::crypt::Encrypted;
use laravel::db::Condition;
use laravel::event::{Event, listener};
use laravel::hash::PasswordHash;
use laravel::mail::Address;
use laravel::model::{BelongsTo, Faker, IntoCreate, create, factory, model, update};
use laravel::time::Timestamp;

use crate::models::Role;

#[model]
#[derive(Authenticatable)]
pub struct User {
    pub id: i64,
    pub name: String,
    pub email: String,
    pub role_id: i64,
    pub provider: Option<String>,
    #[serde(skip)]
    pub provider_id: Option<String>,
    pub avatar: Option<String>,
    pub email_verified_at: Option<Timestamp>,
    #[serde(skip)]
    pub password: Option<PasswordHash>,
    #[serde(skip)]
    pub remember_token: Option<RememberToken>,
    #[serde(skip)]
    pub two_factor: Option<Encrypted<TwoFactorCredentials>>,
    /// What names the account to its passkeys, instead of its address: they may keep it on a server.
    #[serde(skip)]
    pub passkey_handle: Option<String>,
    /// The password alone opens nothing any more.
    #[default]
    pub only_passkeys: bool,
    /// For the accounts that have passkeys and no application: those of the application are kept with it.
    #[serde(skip)]
    pub recovery_codes: Option<Encrypted<Vec<String>>>,
    pub last_login_at: Option<Timestamp>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to]
    pub role: BelongsTo<Role>,
}

impl User {
    pub fn is_admin(&self) -> bool {
        self.role_id == Role::ADMIN
    }

    /// Whether the account has a password or an SSO provider. An account that was
    /// just added from the panel has neither.
    pub fn can_sign_in(&self) -> bool {
        self.password.is_some() || self.provider_id.is_some()
    }

    pub fn is_able_to_sign_in() -> Condition {
        User::password.is_not_null() | User::provider_id.is_not_null()
    }
}

impl From<&User> for Address {
    fn from(user: &User) -> Self {
        Address::new(&user.email).with_name(&user.name)
    }
}

#[listener]
pub async fn record_login(event: Event<LoggedIn<User>>) -> laravel::Result<()> {
    let mut user = event.user.clone();

    update!(user {
        last_login_at: laravel::now()
    })
    .await?;

    Ok(())
}

#[factory(User)]
pub struct UserFactory;

impl UserFactory {
    fn definition(fake: &mut Faker) -> impl IntoCreate<User> {
        create!(User {
            name: fake.name(),
            email: fake.unique().email(),
            role_id: Role::ADMIN,
            email_verified_at: laravel::now(),
            password: "password",
        })
    }

    /// An account that can only look.
    pub fn viewer(self) -> Self {
        self.state(|user, _| user.role_id(Role::VIEWER))
    }

    /// An account that has this role.
    pub fn with_role(self, role: &Role) -> Self {
        let role_id = role.id;

        self.state(move |user, _| user.role_id(role_id))
    }

    pub fn unverified(self) -> Self {
        self.state(|user, _| user.email_verified_at(None::<Timestamp>))
    }

    /// An account added from the panel whose owner has not chosen a password yet.
    pub fn invited(self) -> Self {
        self.state(|user, _| user.password(None::<PasswordHash>))
    }
}
