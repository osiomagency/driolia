use laravel::cookie::EncryptCookies;
use laravel::foundation::ApplicationBuilder;
use laravel::validation::PasswordRule;
use laravel::{Application, model};

use crate::config::panel::Panel;
use crate::http::middleware::{
    add_security_headers, filter_cookies, follow_session, guard_front_door, limit_new_visitors,
};
use crate::models::User;
use crate::routes;
use crate::services::identity::Confirmation;
use crate::support::view_filters;

laravel::db::migrations!(fn migrations = "database/migrations");

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .with_migrations(migrations())
        .with_schema(laravel::db::schema!("database/schema"))
        .with_services(|app| {
            app.instance(PasswordRule::min(12));
            app.instance(Confirmation::Asked);
        })
        .with_middleware(|middleware, config| {
            middleware.trust_proxies(&config.section::<Panel>().trusted_proxies);
            middleware.prepend(guard_front_door).prepend(add_security_headers);
            middleware.web(|web| {
                // From the outside in: the cookies of the browser, their decryption, then the session.
                web.remove::<EncryptCookies>()
                    .prepend(limit_new_visitors)
                    .prepend(EncryptCookies::default())
                    .prepend(filter_cookies)
                    .append(follow_session);
            });
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
            auth.tokens().prefix("driolia_");
        })
        .with_routing(|routing, _| {
            routing
                .web(routes::web::routes)
                .api(routes::api::routes)
                .api_prefix("/api/v1")
                .health("/up");
        })
        .with_errors(|errors, _| {
            // The Telegram bot token must not end up readable in the session.
            errors.dont_flash(["token"]);
        })
        .with_views(|views, _| {
            views.minijinja(view_filters::register);
        })
}

pub fn create() -> Application {
    configure().create()
}
