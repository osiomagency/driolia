use laravel::db::Json;
use laravel::model::{BelongsToMany, Faker, HasMany, IntoCreate, create, factory, model};
use laravel::time::Timestamp;
use serde::{Serialize, Serializer};

use crate::models::{ServerGroup, User};
use crate::support::dangerous_commands::Dangerous;

/// What a role may allow. The state of the servers is not in the list: every account sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Permission {
    ManageServers,
    DeleteServers,
    RunCommands,
    ScheduleCommands,
    RunAsRoot,
    ReadCommandHistory,
    ControlServices,
    ReadLogs,
    InstallUpdates,
    RebootServers,
    ReadSecurity,
    ManageFirewall,
    ManageSshAccess,
    AcknowledgeProblems,
    ManageMaintenance,
    ManageMonitors,
    ManageAlertRules,
    ManageCustomMetrics,
    ManageGroups,
    ManageChannels,
    ManageUsers,
    ManageRoles,
}

impl Permission {
    /// By area, in display order.
    pub const AREAS: [(&str, &[Self]); 7] = [
        ("Serveurs", &[Self::ManageServers, Self::DeleteServers]),
        (
            "Commandes",
            &[
                Self::RunCommands,
                Self::ScheduleCommands,
                Self::RunAsRoot,
                Self::ReadCommandHistory,
            ],
        ),
        ("Services et Docker", &[Self::ControlServices, Self::ReadLogs]),
        ("Système", &[Self::InstallUpdates, Self::RebootServers]),
        (
            "Sécurité",
            &[Self::ReadSecurity, Self::ManageFirewall, Self::ManageSshAccess],
        ),
        (
            "Supervision",
            &[
                Self::AcknowledgeProblems,
                Self::ManageMaintenance,
                Self::ManageMonitors,
                Self::ManageAlertRules,
                Self::ManageCustomMetrics,
            ],
        ),
        (
            "Panel",
            &[
                Self::ManageGroups,
                Self::ManageChannels,
                Self::ManageUsers,
                Self::ManageRoles,
            ],
        ),
    ];

    pub fn all() -> impl Iterator<Item = Self> {
        Self::AREAS
            .into_iter()
            .flat_map(|(_, permissions)| permissions.iter().copied())
    }

    /// The name kept in the database and used by the views. It never changes.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ManageServers => "manage_servers",
            Self::DeleteServers => "delete_servers",
            Self::RunCommands => "run_commands",
            Self::ScheduleCommands => "schedule_commands",
            Self::RunAsRoot => "run_as_root",
            Self::ReadCommandHistory => "read_command_history",
            Self::ControlServices => "control_services",
            Self::ReadLogs => "read_logs",
            Self::InstallUpdates => "install_updates",
            Self::RebootServers => "reboot_servers",
            Self::ReadSecurity => "read_security",
            Self::ManageFirewall => "manage_firewall",
            Self::ManageSshAccess => "manage_ssh_access",
            Self::AcknowledgeProblems => "acknowledge_problems",
            Self::ManageMaintenance => "manage_maintenance",
            Self::ManageMonitors => "manage_monitors",
            Self::ManageAlertRules => "manage_alert_rules",
            Self::ManageCustomMetrics => "manage_custom_metrics",
            Self::ManageGroups => "manage_groups",
            Self::ManageChannels => "manage_channels",
            Self::ManageUsers => "manage_users",
            Self::ManageRoles => "manage_roles",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::all().find(|permission| permission.as_str() == name)
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::ManageServers => "Ajouter et modifier des serveurs",
            Self::DeleteServers => "Retirer des serveurs",
            Self::RunCommands => "Utiliser le terminal et la commande groupée",
            Self::ScheduleCommands => "Gérer les commandes programmées",
            Self::RunAsRoot => "Lancer des commandes en root",
            Self::ReadCommandHistory => "Voir l'historique des commandes",
            Self::ControlServices => "Démarrer, arrêter et redémarrer les services",
            Self::ReadLogs => "Lire les journaux",
            Self::InstallUpdates => "Installer les mises à jour",
            Self::RebootServers => "Redémarrer les serveurs",
            Self::ReadSecurity => "Voir la sécurité des serveurs",
            Self::ManageFirewall => "Gérer le pare-feu",
            Self::ManageSshAccess => "Gérer les accès SSH",
            Self::AcknowledgeProblems => "Prendre en charge un problème",
            Self::ManageMaintenance => "Mettre en maintenance",
            Self::ManageMonitors => "Gérer les sondes",
            Self::ManageAlertRules => "Gérer les règles d'alerte",
            Self::ManageCustomMetrics => "Gérer les métriques personnalisées",
            Self::ManageGroups => "Gérer les groupes de serveurs",
            Self::ManageChannels => "Gérer les canaux de notification",
            Self::ManageUsers => "Gérer les comptes",
            Self::ManageRoles => "Gérer les rôles",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::ManageServers => "Leur nom, leur groupe, leur adresse et leur connexion au panel.",
            Self::DeleteServers => "Leur historique est effacé avec eux.",
            Self::RunCommands => {
                "Sous un compte sans droits, qui regarde mais ne peut ni effacer ni modifier le serveur."
            }
            Self::ScheduleCommands => "Lancées par le panel à heure fixe, sous le même compte sans droits.",
            Self::RunAsRoot => {
                "Avec les droits du compte de connexion. Seule la liste des commandes dangereuses, plus bas, l'arrête encore : une personne décidée peut la contourner."
            }
            Self::ReadCommandHistory => "Les commandes lancées et leur résultat, qui peuvent contenir des secrets.",
            Self::ControlServices => "Les conteneurs Docker aussi.",
            Self::ReadLogs => "Ceux des services et des conteneurs, qui peuvent contenir des secrets.",
            Self::InstallUpdates => "Les paquets du système.",
            Self::RebootServers => "La machine entière.",
            Self::ReadSecurity => "Leurs points faibles, leur pare-feu et leurs clés SSH, sans rien changer.",
            Self::ManageFirewall => "Ouvrir et fermer des ports, bloquer des adresses.",
            Self::ManageSshAccess => "Ajouter une clé ouvre le compte qui la reçoit, root compris.",
            Self::AcknowledgeProblems => "Avec une note pour les autres.",
            Self::ManageMaintenance => "Suspendre les alertes d'un serveur ou d'un groupe.",
            Self::ManageMonitors => "Les sites et les ports que le panel appelle.",
            Self::ManageAlertRules => "Ce qui déclenche une alerte.",
            Self::ManageCustomMetrics => "Chacune lance une commande chaque minute, sous le même compte sans droits.",
            Self::ManageGroups => "Les créer et choisir leurs serveurs.",
            Self::ManageChannels => "Où partent les alertes de tout le panel.",
            Self::ManageUsers => "Seulement ceux qui n'ont pas plus de droits.",
            Self::ManageRoles => "Seulement avec les droits que l'on a soi-même.",
        }
    }

    /// Whoever runs the command of their choice as root can do everything else on the server. Without `RunAsRoot`,
    /// the commands go through `limited_shell`.
    pub fn gives_full_control(self) -> bool {
        matches!(self, Self::RunAsRoot | Self::ManageSshAccess)
    }

    /// What concerns the whole panel, and so never fits a role limited to some groups.
    pub fn is_panel_wide(self) -> bool {
        matches!(
            self,
            Self::ManageGroups | Self::ManageChannels | Self::ManageUsers | Self::ManageRoles
        )
    }
}

impl Serialize for Permission {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// What an account may do, and on which servers. `Rights` answers the questions.
#[model]
pub struct Role {
    pub id: i64,
    pub name: String,
    /// The names of the permissions. One the panel does not know is ignored.
    #[default]
    pub permissions: Json<Vec<String>>,
    /// Whether it only sees the servers of its groups.
    #[default]
    pub is_limited: bool,
    /// The names of the `dangerous_commands` it may run all the same: those the panel learns later stay refused.
    #[default]
    pub allowed_commands: Json<Vec<String>>,
    /// The patterns it refuses on top of them.
    #[default]
    pub blocked_commands: Json<Vec<String>>,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,

    #[belongs_to_many]
    pub server_groups: BelongsToMany<ServerGroup>,
    #[has_many]
    pub users: HasMany<User>,
}

impl Role {
    /// "Administrateur": everything, everywhere, whatever the panel learns to do.
    pub const ADMIN: i64 = 1;

    /// "Lecture seule": sees the state of every server, and nothing else.
    pub const VIEWER: i64 = 2;

    pub fn is_built_in(&self) -> bool {
        matches!(self.id, Self::ADMIN | Self::VIEWER)
    }

    /// The name of the role for programs: that of the ones made in the panel can change.
    pub fn key(id: i64) -> &'static str {
        match id {
            Self::ADMIN => "admin",
            Self::VIEWER => "viewer",
            _ => "custom",
        }
    }

    /// The patterns that its accounts may not run. Administrators run everything.
    pub fn refused_commands(&self) -> Vec<String> {
        if self.id == Self::ADMIN {
            return Vec::new();
        }

        Dangerous::all()
            .filter(|command| !self.allowed_commands.iter().any(|name| name == command.name))
            .flat_map(Dangerous::patterns)
            .map(str::to_owned)
            .chain(self.blocked_commands.iter().cloned())
            .collect()
    }

    /// What it really allows, whatever its row says.
    pub fn effective_permissions(&self) -> Vec<Permission> {
        match self.id {
            Self::ADMIN => Permission::all().collect(),
            Self::VIEWER => Vec::new(),
            _ => Permission::all()
                .filter(|permission| self.permissions.iter().any(|name| name == permission.as_str()))
                .filter(|permission| !(self.is_limited && permission.is_panel_wide()))
                .collect(),
        }
    }
}

#[factory(Role)]
pub struct RoleFactory;

impl RoleFactory {
    /// Allows nothing more than "Lecture seule", on every server.
    fn definition(fake: &mut Faker) -> impl IntoCreate<Role> {
        create!(Role {
            name: fake.unique().name(),
        })
    }

    pub fn allowing(self, permissions: &[Permission]) -> Self {
        let names: Vec<String> = permissions
            .iter()
            .map(|permission| permission.as_str().to_owned())
            .collect();

        self.state(move |role, _| role.permissions(names.clone()))
    }

    /// Only for the servers of its groups, to attach afterwards.
    pub fn limited(self) -> Self {
        self.state(|role, _| role.is_limited(true))
    }
}
