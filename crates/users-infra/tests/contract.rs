//! SUÍTE DE CONTRATO: o mesmo conjunto de testes roda contra TODO armazenamento.
//! Um provedor novo só é aceito se passar aqui — é isso que torna o banco trocável.
//!
//! - memória e SQLite rodam sempre;
//! - Postgres roda quando `TEST_POSTGRES_URL` aponta para um servidor
//!   (ex.: `postgres://postgres:postgres@localhost:5432/postgres`); cada teste cria um banco novo.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{Duration, TimeZone, Utc};
use kernel::{Clock, TenantId, Timestamp, truncate_micros};
use users_application::Commands;
use users_application::dto::UserListFilter;
use users_application::outbox::{EmailNotifications, OutboxDispatcher};
use users_application::ports::{EmailMessage, EmailSender, RepoError, RoleRepository, UserRepository};
use users_application::{Requester, UsersService};
use users_domain::{LOCKOUT_MINUTES, MAX_FAILED_LOGINS, Role, RoleId, UserId};
use users_infra::Store;
use users_infra::migration;
use users_infra::system::{Pbkdf2Hasher, RandomTokens, UuidV7};
use uuid::Uuid;

const PASSWORD: &str = "SenhaForte123";

fn tenant_a() -> TenantId {
    TenantId(Uuid::from_u128(0xA))
}
fn tenant_b() -> TenantId {
    TenantId(Uuid::from_u128(0xB))
}

// ---------- Dublês de teste (adapters de teste para ports) ----------

struct FakeClock(Mutex<Timestamp>);

impl FakeClock {
    fn advance(&self, by: Duration) {
        let mut now = self.0.lock().unwrap();
        *now = truncate_micros(*now + by);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Timestamp {
        *self.0.lock().unwrap()
    }
}

#[derive(Default)]
struct CapturingEmail(Mutex<Vec<EmailMessage>>);

impl CapturingEmail {
    fn count(&self) -> usize {
        self.0.lock().unwrap().len()
    }
    /// Código enviado no último e-mail para o destinatário.
    fn last_token_for(&self, to: &str) -> String {
        let sent = self.0.lock().unwrap();
        let body = &sent.iter().rev().find(|m| m.to == to).expect("e-mail enviado").body;
        body.rsplit(' ').next().unwrap().to_string()
    }
}

#[async_trait]
impl EmailSender for CapturingEmail {
    async fn send(&self, message: EmailMessage) -> Result<(), String> {
        self.0.lock().unwrap().push(message);
        Ok(())
    }
}

/// A aplicação real (mesmos casos de uso da API) sobre o armazenamento em teste.
struct App {
    svc: UsersService,
    store: Arc<dyn Store>,
    clock: Arc<FakeClock>,
    email: Arc<CapturingEmail>,
    dispatcher: OutboxDispatcher,
}

impl App {
    async fn new(store: Arc<dyn Store>) -> Self {
        store.migrate().await.unwrap();
        // Com microssegundos: prova que a normalização portável não perde precisão útil.
        let start = Utc.with_ymd_and_hms(2026, 12, 1, 12, 30, 45).unwrap() + Duration::microseconds(123_456);
        let clock = Arc::new(FakeClock(Mutex::new(start)));
        let email = Arc::new(CapturingEmail::default());
        let svc = UsersService {
            users: store.clone(),
            roles: store.clone(),
            queries: store.clone(),
            hasher: Arc::new(Pbkdf2Hasher { iterations: 1_000 }),
            tokens: Arc::new(RandomTokens),
            clock: clock.clone(),
            ids: Arc::new(UuidV7),
        };
        let dispatcher = OutboxDispatcher::new(
            store.clone(),
            vec![Arc::new(EmailNotifications { email: email.clone(), inbox: store.clone(), clock: clock.clone() })],
            clock.clone(),
        );
        Self { svc, store, clock, email, dispatcher }
    }

    async fn dispatch(&self) -> usize {
        self.dispatcher.dispatch_pending(100).await.unwrap()
    }

    fn register_cmd(email: &str, name: &str) -> Commands::RegisterUser {
        Commands::RegisterUser { email: email.into(), name: name.into(), password: PASSWORD.into() }
    }

    fn login_cmd(email: &str, password: &str) -> Commands::Login {
        Commands::Login { email: email.into(), password: password.into() }
    }

    /// Cadastra, entrega o e-mail (outbox) e verifica: devolve um usuário ativo.
    async fn active_user(&self, tenant: TenantId, email: &str, name: &str) -> Uuid {
        let id = self.svc.register(tenant, Self::register_cmd(email, name)).await.unwrap();
        self.dispatch().await;
        let token = self.email.last_token_for(email);
        self.svc.verify_email(tenant, Commands::VerifyEmail { email: email.into(), token }).await.unwrap();
        id
    }
}

/// A própria aplicação (pode tudo): para preparar os cenários.
fn sys() -> Requester {
    Requester::system()
}

// ---------- Provedores ----------

async fn memory() -> Arc<dyn Store> {
    users_infra::open("memory:").await.unwrap()
}

async fn sqlite() -> Arc<dyn Store> {
    let dir = std::env::temp_dir().join("template-rust-tests");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{}.db", Uuid::now_v7()));
    users_infra::open(&format!("sqlite://{}", path.display())).await.unwrap()
}

async fn postgres() -> Option<Arc<dyn Store>> {
    let admin_url = std::env::var("TEST_POSTGRES_URL").ok()?;
    let admin = users_infra::sql::PgStore::connect(&admin_url, users_infra::PoolConfig::default()).await.unwrap();
    let db = format!("t{}", Uuid::now_v7().simple());
    // Nome gerado aqui (UUID), não vem de fora.
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {db}"))).execute(admin.pool()).await.unwrap();
    let base = admin_url.rsplit_once('/').unwrap().0;
    Some(users_infra::open(&format!("{base}/{db}")).await.unwrap())
}

macro_rules! contract_suite {
    ($($test:ident),* $(,)?) => {
        mod on_memory {
            $( #[tokio::test] async fn $test() { super::$test(super::memory().await).await } )*
        }
        mod on_sqlite {
            $( #[tokio::test] async fn $test() { super::$test(super::sqlite().await).await } )*
        }
        mod on_postgres {
            $(
                #[tokio::test]
                async fn $test() {
                    match super::postgres().await {
                        Some(store) => super::$test(store).await,
                        None => eprintln!("IGNORADO: defina TEST_POSTGRES_URL para rodar contra o Postgres"),
                    }
                }
            )*
        }
    };
}

contract_suite!(
    fluxo_completo_cadastro_email_verificacao_login,
    email_unico_por_tenant,
    indice_unico_do_banco_vira_erro_neutro,
    bloqueio_por_tentativas_persiste,
    reset_de_senha_sem_revelar_existencia,
    papeis_atribuidos_e_revogados,
    conflito_de_concorrencia,
    isolamento_entre_tenants,
    listagem_pagina_e_busca,
    entrega_duplicada_nao_reenvia_email,
    dados_migram_de_sqlite_sem_perdas,
    sessoes_antigas_caem_ao_trocar_senha_e_desativar,
    so_o_admin_gerencia_usuarios_e_papeis,
);

// ---------- Testes ----------

async fn fluxo_completo_cadastro_email_verificacao_login(store: Arc<dyn Store>) {
    let app = App::new(store).await;
    let created = app.clock.now();
    let id = app.svc.register(tenant_a(), App::register_cmd(" Ana@Exemplo.com ", "Ana Souza")).await.unwrap();

    // Pendente: não loga, e o e-mail só sai quando o outbox é processado.
    let err = app.svc.login(tenant_a(), App::login_cmd("ana@exemplo.com", PASSWORD)).await.unwrap_err();
    assert_eq!(err.code, "user.not_verified");
    assert_eq!(app.email.count(), 0);
    assert_eq!(app.dispatch().await, 1);

    let token = app.email.last_token_for("ana@exemplo.com");
    app.svc.verify_email(tenant_a(), Commands::VerifyEmail { email: "ana@exemplo.com".into(), token }).await.unwrap();
    assert_eq!(app.svc.login(tenant_a(), App::login_cmd("ANA@exemplo.com", PASSWORD)).await.unwrap(), id);

    let dto = app.svc.get_user(&sys(), tenant_a(), id).await.unwrap();
    assert_eq!(dto.email, "ana@exemplo.com");
    assert_eq!(dto.status, "Active");
    assert_eq!(dto.created_at, created);
    assert_eq!(dto.last_login_at, Some(app.clock.now()));
}

async fn email_unico_por_tenant(store: Arc<dyn Store>) {
    let app = App::new(store).await;
    app.svc.register(tenant_a(), App::register_cmd("dup@exemplo.com", "Um")).await.unwrap();
    let err = app.svc.register(tenant_a(), App::register_cmd("DUP@exemplo.com", "Dois")).await.unwrap_err();
    assert_eq!(err.code, "user.email_in_use");
    app.svc.register(tenant_b(), App::register_cmd("dup@exemplo.com", "Três")).await.unwrap();
}

async fn indice_unico_do_banco_vira_erro_neutro(store: Arc<dyn Store>) {
    let app = App::new(store).await;
    app.svc
        .create_role(&sys(), tenant_a(), Commands::CreateRole { name: "admin".into(), description: None })
        .await
        .unwrap();

    // Pula a checagem do caso de uso: quem barra é o armazenamento, com erro neutro.
    let mut dup = Role::create(RoleId(Uuid::now_v7()), tenant_a(), "admin", None, app.clock.now()).unwrap();
    assert!(matches!(RoleRepository::insert(app.store.as_ref(), &mut dup).await, Err(RepoError::Duplicate)));
}

async fn bloqueio_por_tentativas_persiste(store: Arc<dyn Store>) {
    let app = App::new(store).await;
    app.active_user(tenant_a(), "bob@exemplo.com", "Bob").await;

    for _ in 0..MAX_FAILED_LOGINS {
        let err = app.svc.login(tenant_a(), App::login_cmd("bob@exemplo.com", "errada")).await.unwrap_err();
        assert_eq!(err.code, "user.invalid_credentials");
    }
    let err = app.svc.login(tenant_a(), App::login_cmd("bob@exemplo.com", PASSWORD)).await.unwrap_err();
    assert_eq!(err.code, "user.locked");

    app.clock.advance(Duration::minutes(LOCKOUT_MINUTES) + Duration::seconds(1));
    app.svc.login(tenant_a(), App::login_cmd("bob@exemplo.com", PASSWORD)).await.unwrap();
}

async fn reset_de_senha_sem_revelar_existencia(store: Arc<dyn Store>) {
    let app = App::new(store).await;
    app.active_user(tenant_a(), "carla@exemplo.com", "Carla").await;

    let before = app.email.count();
    app.svc.request_password_reset(tenant_a(), "ninguem@exemplo.com").await.unwrap();
    app.svc.request_password_reset(tenant_a(), "carla@exemplo.com").await.unwrap();
    app.dispatch().await;
    assert_eq!(app.email.count(), before + 1);

    let token = app.email.last_token_for("carla@exemplo.com");
    let reset = |token: String, password: &str| Commands::ResetPassword {
        email: "carla@exemplo.com".into(),
        token,
        new_password: password.into(),
    };
    app.svc.reset_password(tenant_a(), reset(token.clone(), "NovaSenha456")).await.unwrap();
    let err = app.svc.reset_password(tenant_a(), reset(token, "OutraSenha789")).await.unwrap_err();
    assert_eq!(err.code, "user.invalid_token");

    app.svc.login(tenant_a(), App::login_cmd("carla@exemplo.com", "NovaSenha456")).await.unwrap();
    let err = app.svc.login(tenant_a(), App::login_cmd("carla@exemplo.com", PASSWORD)).await.unwrap_err();
    assert_eq!(err.code, "user.invalid_credentials");
}

async fn papeis_atribuidos_e_revogados(store: Arc<dyn Store>) {
    let app = App::new(store).await;
    let user = app.active_user(tenant_a(), "dani@exemplo.com", "Dani").await;
    let role = |name: &str| Commands::CreateRole { name: name.into(), description: None };
    let admin = app.svc.create_role(&sys(), tenant_a(), role("Admin")).await.unwrap();
    let finance = app.svc.create_role(&sys(), tenant_a(), role("financeiro")).await.unwrap();
    assert_eq!(app.svc.create_role(&sys(), tenant_a(), role("ADMIN")).await.unwrap_err().code, "role.name_in_use");

    app.svc.assign_role(&sys(), tenant_a(), user, admin).await.unwrap();
    app.svc.assign_role(&sys(), tenant_a(), user, finance).await.unwrap();
    let err = app.svc.assign_role(&sys(), tenant_a(), user, admin).await.unwrap_err();
    assert_eq!(err.code, "user.role_already_assigned");
    assert_eq!(app.svc.get_user(&sys(), tenant_a(), user).await.unwrap().roles, ["admin", "financeiro"]);

    app.svc.revoke_role(&sys(), tenant_a(), user, admin).await.unwrap();
    let dto = app.svc.get_user(&sys(), tenant_a(), user).await.unwrap();
    assert_eq!(dto.roles, ["financeiro"]);
    assert!(dto.version > 1);
}

async fn sessoes_antigas_caem_ao_trocar_senha_e_desativar(store: Arc<dyn Store>) {
    let app = App::new(store).await;
    let user = app.active_user(tenant_a(), "gil@exemplo.com", "Gil").await;
    let role = app
        .svc
        .create_role(&sys(), tenant_a(), Commands::CreateRole { name: "vendas".into(), description: None })
        .await;
    app.svc.assign_role(&sys(), tenant_a(), user, role.unwrap()).await.unwrap();
    let old_token = app.clock.now().timestamp();
    assert_eq!(app.svc.session_roles(tenant_a(), user, old_token).await.unwrap(), Some(vec!["vendas".into()]));

    // Trocou a senha: o token de antes deixa de valer; um login novo vale.
    app.clock.advance(Duration::seconds(5));
    let change = Commands::ChangePassword { current_password: PASSWORD.into(), new_password: "NovaSenha456".into() };
    app.svc.change_password(tenant_a(), user, change).await.unwrap();
    assert_eq!(app.svc.session_roles(tenant_a(), user, old_token).await.unwrap(), None);
    let new_token = app.clock.now().timestamp();
    assert!(app.svc.session_roles(tenant_a(), user, new_token).await.unwrap().is_some());

    // Desativado: nenhuma sessão vale. Usuário inexistente também não.
    app.svc.deactivate(&sys(), tenant_a(), user).await.unwrap();
    assert_eq!(app.svc.session_roles(tenant_a(), user, new_token).await.unwrap(), None);
    assert_eq!(app.svc.session_roles(tenant_a(), Uuid::now_v7(), new_token).await.unwrap(), None);
}

async fn conflito_de_concorrencia(store: Arc<dyn Store>) {
    let app = App::new(store).await;
    let id = UserId(app.active_user(tenant_a(), "eva@exemplo.com", "Eva").await);

    // Dois administradores abrem o mesmo usuário ao mesmo tempo.
    let mut first = UserRepository::get(app.store.as_ref(), tenant_a(), id).await.unwrap().unwrap();
    let mut second = UserRepository::get(app.store.as_ref(), tenant_a(), id).await.unwrap().unwrap();

    second.rename("Eva Lima", app.clock.now()).unwrap();
    UserRepository::save(app.store.as_ref(), &mut second, vec![]).await.unwrap();

    first.deactivate(app.clock.now()).unwrap();
    let result = UserRepository::save(app.store.as_ref(), &mut first, vec![]).await;
    assert!(matches!(result, Err(RepoError::Conflict)));
}

async fn isolamento_entre_tenants(store: Arc<dyn Store>) {
    let app = App::new(store).await;
    let id = app.svc.register(tenant_a(), App::register_cmd("fabio@exemplo.com", "Fábio")).await.unwrap();

    assert_eq!(app.svc.list_users(&sys(), tenant_a(), UserListFilter::default()).await.unwrap().total, 1);
    assert_eq!(app.svc.list_users(&sys(), tenant_b(), UserListFilter::default()).await.unwrap().total, 0);
    assert_eq!(app.svc.get_user(&sys(), tenant_b(), id).await.unwrap_err().code, "user.not_found");
    let err = app.svc.login(tenant_b(), App::login_cmd("fabio@exemplo.com", PASSWORD)).await.unwrap_err();
    assert_eq!(err.code, "user.invalid_credentials");
}

async fn listagem_pagina_e_busca(store: Arc<dyn Store>) {
    let app = App::new(store).await;
    for name in ["Ana Paula", "Bruno", "Carlos", "Mariana", "Paulo"] {
        let email = format!("{}@exemplo.com", name.replace(' ', "").to_lowercase());
        app.svc.register(tenant_a(), App::register_cmd(&email, name)).await.unwrap();
    }

    let page2 = app
        .svc
        .list_users(&sys(), tenant_a(), UserListFilter { page: 2, page_size: 2, ..Default::default() })
        .await
        .unwrap();
    assert_eq!(page2.total, 5);
    assert_eq!(page2.items.iter().map(|u| u.name.as_str()).collect::<Vec<_>>(), ["Carlos", "Mariana"]);

    let search = UserListFilter { search: Some("PAUL".into()), ..Default::default() };
    let found = app.svc.list_users(&sys(), tenant_a(), search).await.unwrap();
    assert_eq!(found.items.iter().map(|u| u.name.as_str()).collect::<Vec<_>>(), ["Ana Paula", "Paulo"]);
}

async fn entrega_duplicada_nao_reenvia_email(store: Arc<dyn Store>) {
    let app = App::new(store).await;
    app.svc.register(tenant_a(), App::register_cmd("gil@exemplo.com", "Gil")).await.unwrap();
    let message = app.store.fetch_pending(10, 10).await.unwrap().remove(0);
    app.dispatch().await;

    // At-least-once: a mesma mensagem chega de novo. O Inbox impede o segundo e-mail.
    app.dispatcher.deliver(&message).await.unwrap();
    assert_eq!(app.email.count(), 1);
}

async fn dados_migram_de_sqlite_sem_perdas(target: Arc<dyn Store>) {
    // Origem: SQLite com 2 tenants, usuários em vários estados, papéis, tokens, outbox e inbox.
    let source = App::new(sqlite().await).await;
    for tenant in [tenant_a(), tenant_b()] {
        let role = source
            .svc
            .create_role(
                &sys(),
                tenant,
                Commands::CreateRole { name: "admin".into(), description: Some("Administração".into()) },
            )
            .await
            .unwrap();
        for i in 0..3 {
            let id = source.active_user(tenant, &format!("user{i}@exemplo.com"), &format!("Usuário {i} ção/ü")).await;
            source.svc.assign_role(&sys(), tenant, id, role).await.unwrap();
            source.clock.advance(Duration::microseconds(123_456));
        }
        source.svc.register(tenant, App::register_cmd("pendente@exemplo.com", "Pendente")).await.unwrap();
    }
    source.dispatch().await;

    let report = migration::copy(source.store.as_ref(), target.as_ref()).await.unwrap();
    assert!(migration::all_match(&report), "{report:#?}");
    let rows = |table: &str| report.iter().find(|r| r.source.table == table).unwrap().target.rows;
    assert_eq!(rows("users_user"), 8);
    assert_eq!(rows("users_user_role"), 6);
    assert_eq!(rows("users_user_token"), 8);

    // A aplicação funciona normalmente no banco novo (login com a senha migrada).
    let migrated = App::new(target).await;
    migrated.svc.login(tenant_a(), App::login_cmd("user0@exemplo.com", PASSWORD)).await.unwrap();
}

// ---------- Autorização (nos casos de uso, não no HTTP) ----------

async fn so_o_admin_gerencia_usuarios_e_papeis(store: Arc<dyn Store>) {
    let app = App::new(store).await;
    let alice = app.active_user(tenant_a(), "alice@exemplo.com", "Alice").await;
    let bob = app.active_user(tenant_a(), "bob@exemplo.com", "Bob").await;
    let member = Requester::new(alice, vec!["suporte".into()]);
    let admin = Requester::new(bob, vec![kernel::roles::ADMIN.into()]);

    // Quem não é admin: só os próprios dados.
    assert!(app.svc.get_user(&member, tenant_a(), alice).await.is_ok());
    app.svc.rename(&member, tenant_a(), alice, "Alice Souza").await.unwrap();
    assert_eq!(forbidden(app.svc.get_user(&member, tenant_a(), bob).await), "auth.forbidden");
    assert_eq!(forbidden(app.svc.rename(&member, tenant_a(), bob, "Outro").await), "auth.forbidden");
    assert_eq!(forbidden(app.svc.list_users(&member, tenant_a(), UserListFilter::default()).await), "auth.forbidden");
    assert_eq!(forbidden(app.svc.list_roles(&member, tenant_a()).await), "auth.forbidden");
    assert_eq!(forbidden(app.svc.deactivate(&member, tenant_a(), bob).await), "auth.forbidden");
    let create = || Commands::CreateRole { name: "auditoria".into(), description: None };
    assert_eq!(forbidden(app.svc.create_role(&member, tenant_a(), create()).await), "auth.forbidden");

    // Admin: gerencia todos, mas não desativa a si mesmo (não fica sem administrador por engano).
    let role = app.svc.create_role(&admin, tenant_a(), create()).await.unwrap();
    app.svc.assign_role(&admin, tenant_a(), alice, role).await.unwrap();
    assert_eq!(app.svc.list_users(&admin, tenant_a(), UserListFilter::default()).await.unwrap().total, 2);
    assert_eq!(forbidden(app.svc.deactivate(&admin, tenant_a(), bob).await), "user.self_deactivate");
    app.svc.deactivate(&admin, tenant_a(), alice).await.unwrap();

    // Conta criada pelo admin já nasce verificada e com o papel (sem e-mail de verificação).
    let sent = app.email.count();
    let carol =
        app.svc.create_member(&admin, tenant_a(), "carol@exemplo.com", "Carol", PASSWORD, "suporte").await.unwrap();
    assert_eq!(app.svc.get_user(&admin, tenant_a(), carol).await.unwrap().roles, ["suporte"]);
    app.svc.login(tenant_a(), App::login_cmd("carol@exemplo.com", PASSWORD)).await.unwrap();
    app.dispatch().await;
    assert_eq!(app.email.count(), sent);
    let err = app.svc.create_member(&member, tenant_a(), "dan@exemplo.com", "Dan", PASSWORD, "suporte").await;
    assert_eq!(forbidden(err), "auth.forbidden");
}

/// Código do erro de um resultado que tinha de falhar.
fn forbidden<T: std::fmt::Debug>(result: kernel::AppResult<T>) -> &'static str {
    result.unwrap_err().code
}
