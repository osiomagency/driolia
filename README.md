<div align="center">

<img src="docs/images/logo.svg" alt="" width="72" height="72">

<h1>Driolia</h1>

<p><b>Tous tes serveurs Linux, dans un seul panel.</b><br>
Surveille-les, sois prévenu quand quelque chose casse, et répare depuis ton navigateur.</p>

<p>
<a href="#installer">Installer</a> ·
<a href="#ce-quil-fait">Ce qu'il fait</a> ·
<a href="#connecter-un-serveur">Connecter un serveur</a> ·
<a href="#au-quotidien">Au quotidien</a> ·
<a href="SECURITY.md">Sécurité</a> ·
<a href="CONTRIBUTING.md">Contribuer</a>
</p>

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/accueil-sombre.webp"><img src="docs/images/accueil-clair.webp" alt="La vue d'ensemble du panel : la charge du parc sur 24 heures, les problèmes en cours et la liste des serveurs."></picture>

</div>

Driolia s'installe sur ton propre serveur, et tes données y restent. Une commande suffit pour l'installer, une autre pour le mettre à jour.

*Driolia is a self-hosted panel to monitor and manage Linux servers. Its interface and its documentation are in French for now.*

> [!WARNING]
> Le projet est jeune, et le panel peut exécuter des commandes en root sur tes serveurs. Essaie-le d'abord sur une machine sans importance, et lis [la page sécurité](SECURITY.md).

## Ce qu'il fait

<table>
<tr>
<td width="50%" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/serveur-sombre.webp"><img src="docs/images/serveur-clair.webp" alt="La page d'un serveur : processeur, mémoire, trafic, disques et problème en cours."></picture>
<br><b>Surveiller</b><br>
Processeur, mémoire, disques, réseau, services et conteneurs Docker, relevés chaque minute et gardés jusqu'à 3 ans. Tu peux ajouter tes propres métriques.
</td>
<td width="50%" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/sondes-sombre.webp"><img src="docs/images/sondes-clair.webp" alt="La liste des sondes : disponibilité, temps de réponse et expiration du certificat de chaque site."></picture>
<br><b>Alerter</b><br>
Des sondes appellent tes sites et tes ports. Les alertes partent par e-mail, Discord, Slack, Telegram, ntfy ou webhook, avec des règles que tu choisis.
</td>
</tr>
<tr>
<td width="50%" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/terminal-sombre.webp"><img src="docs/images/terminal-clair.webp" alt="Un terminal ouvert dans le navigateur, connecté à un serveur."></picture>
<br><b>Gérer</b><br>
Un vrai terminal dans le navigateur, des commandes groupées ou programmées, les services, les conteneurs, les mises à jour et les redémarrages.
</td>
<td width="50%" valign="top">
<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/securite-sombre.webp"><img src="docs/images/securite-clair.webp" alt="Le contrôle de sécurité d'un serveur : une note de 91 sur 100 et trois points à corriger."></picture>
<br><b>Protéger</b><br>
Un contrôle de sécurité noté sur 100, le pare-feu et les clés SSH. Un changement qui coupe l'accès s'annule tout seul.
</td>
</tr>
</table>

Et aussi :

- **Partager** : des comptes et des rôles sur mesure, limités à certains groupes de serveurs. Près de 90 commandes dangereuses (`rm`, `mkfs`, `reboot`…) sont bloquées au départ, et chaque rôle a sa liste. Sans la permission « Lancer des commandes en root », tout tourne en plus sous un compte sans droits.
- **Protéger les comptes** : clés d'accès (passkeys), codes à usage unique et, si tu le règles, GitHub ou Google.
- **Tableaux de bord** : compose tes propres pages avec des courbes, des jauges et des listes, à déplacer à la souris et à partager. Les serveurs de tous les panneaux se changent en une fois.
- **Brancher ailleurs** : une API en lecture, documentée dans le panel, et [une source de données pour Grafana](grafana/INSTALLATION.md).

<sub>Les serveurs et les adresses des captures sont fictifs.</sub>

## Installer

Il faut :

- un serveur **Debian 12 ou plus récent**, ou **Ubuntu 24.04 ou plus récent**, en x86_64 ou ARM 64 bits ;
- 8 Go de disque libres ;
- un nom de domaine qui pointe vers ce serveur, et ses ports 80 et 443 ouverts.

```sh
git clone https://github.com/osiomagency/driolia.git
cd driolia
sudo bash install.sh
```

Le script demande le nom de domaine, puis ton adresse e-mail et ton mot de passe. Il installe PostgreSQL, compile le panel, le lance comme service et obtient le certificat HTTPS avec Caddy.

La compilation prend de quelques minutes à une demi-heure selon le serveur. Chaque étape affiche sa durée et ce qu'elle fait, et te prévient si plus rien ne bouge. Avec moins de 4 Go de mémoire, le script emprunte de la place sur le disque le temps de compiler.

<details>
<summary><b>Sans nom de domaine, derrière un proxy, sans question : les autres cas</b></summary>

| Situation | Commande |
|---|---|
| Sans nom de domaine, par un tunnel SSH | `sudo bash install.sh --local` |
| Un proxy tourne déjà sur ce serveur | `sudo bash install.sh --domain panel.exemple.fr --no-proxy` |
| Nom qui n'existe que sur ton réseau | `sudo bash install.sh --domain panel.maison --internal-tls` |
| Sans aucune question | `sudo bash install.sh --domain panel.exemple.fr --yes` |

Avec `--internal-tls`, le navigateur et les serveurs qui appellent le panel doivent faire confiance au certificat de Caddy : `/var/lib/caddy/.local/share/caddy/pki/authorities/local/root.crt`.

Relancer le script reprend une installation interrompue. Pour changer d'adresse, relance-le avec un autre `--domain`. Les clés d'accès sont liées à l'adresse du panel : il faudra les recréer.

</details>

## Connecter un serveur

Dans le panel, clique sur « Ajouter un serveur », puis colle la commande affichée sur la machine à connecter. Tu choisis qui appelle l'autre :

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/connexions-sombre.svg"><img src="docs/images/connexions-clair.svg" alt="En SSH, le panel appelle un serveur dont le port SSH est joignable. Avec l'agent, un serveur derrière une box appelle le panel en HTTPS."></picture>

</div>

| | SSH | Agent, accès complet | Agent, métriques seulement |
|---|:---:|:---:|:---:|
| Métriques et alertes | ✅ | ✅ | ✅ |
| Commandes, services, Docker, mises à jour | ✅ | ✅ | ➖ |
| Terminal interactif | ✅ | ➖ | ➖ |
| Aucun port à ouvrir sur le serveur | ➖ | ✅ | ✅ |
| Aucun programme à installer | ✅ | ➖ | ➖ |

Dans le doute, prends SSH. L'agent sert aux machines que le panel ne peut pas joindre. En « métriques seulement », il n'exécute aucune commande du panel.

Quand une nouvelle version du panel change l'agent, un serveur en SSH n'a rien à faire. Les agents se mettent à jour tout seuls, d'abord sur un serveur, puis sur les autres si tout va bien. Tu peux couper cette option dans « Paramètres » et le faire en un clic, ou l'interdire sur un serveur avec `UPDATES='no'` dans `/etc/driolia-agent/config`. Le serveur vérifie lui-même que la version est plus récente et signée par les auteurs de Driolia, et remet l'ancienne si la nouvelle ne joint pas le panel. Un agent d'une version plus ancienne que la 3 demande de relancer sa commande d'installation une dernière fois.

## Mettre à jour

```sh
sudo driolia update
```

Le panel continue de tourner pendant la compilation, puis s'arrête quelques secondes. Sa base est sauvegardée juste avant. Si la nouvelle version ne démarre pas, l'ancienne revient toute seule, avec sa base.

La commande installe la dernière [version publiée](https://github.com/osiomagency/driolia/releases). Pour une autre : `sudo driolia update --ref v1.2.0`.

Le panel cherche ses nouvelles versions une fois par jour et prévient les administrateurs sur la vue d'ensemble. Il demande pour cela à GitHub la liste des versions, sans rien dire de tes serveurs. Tu peux couper cette vérification dans « Paramètres ».

## Au quotidien

| Commande | Effet |
|---|---|
| `sudo driolia status` | Voir si le panel et la collecte tournent |
| `sudo driolia logs` | Suivre les journaux |
| `sudo driolia restart` | Redémarrer le panel et la collecte |
| `sudo driolia backup` | Sauvegarder la base |
| `sudo driolia restore <fichier>` | Revenir à une sauvegarde |
| `sudo driolia panel:user <adresse>` | Créer un administrateur, ou changer un mot de passe |
| `sudo driolia panel:access --reset` | Oublier des règles de connexion qui bloquent tout le monde |

Le serveur d'e-mails se règle dans le panel, page « Paramètres ». Les autres réglages sont dans `/etc/driolia/driolia.env` : connexion par GitHub ou Google, fuseau horaire. Après un changement, lance `sudo driolia restart`.

### Sauvegardes

Les sauvegardes sont dans `/var/backups/driolia`. **Copie-les sur une autre machine, avec `/etc/driolia/driolia.env`.** Ce fichier contient la clé `APP_KEY`, qui chiffre les accès à tes serveurs : sans elle, il faut les reconnecter un par un.

Aucune sauvegarde n'est programmée. Pour en faire une chaque nuit, ajoute cette ligne avec `sudo crontab -e` :

```
0 3 * * * /usr/local/sbin/driolia backup && find /var/backups/driolia -name 'driolia-*.dump' -mtime +14 -delete
```

### Pour aller plus loin

<details>
<summary><b>Mettre le panel derrière nginx</b></summary>

Avec `--no-proxy`, le panel écoute sur `127.0.0.1:8010`. Le proxy doit laisser passer les WebSockets, dont le terminal a besoin :

```nginx
location / {
    proxy_pass http://127.0.0.1:8010;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 1h;
}
```

Si le proxy est sur une autre machine, donne son adresse dans `PANEL_TRUSTED_PROXIES`.

</details>

<details>
<summary><b>Où sont les fichiers</b></summary>

| Dossier | Contenu |
|---|---|
| `/opt/driolia` | Le code et les trois dernières versions compilées |
| `/etc/driolia` | Les réglages |
| `/var/lib/driolia` | Les fichiers du panel |
| `/var/backups/driolia` | Les sauvegardes de la base |
| `/var/cache/driolia` | De quoi compiler. Peut être supprimé : la mise à jour suivante sera plus longue |

</details>

<details>
<summary><b>Désinstaller</b></summary>

Ces commandes suppriment aussi la base et ses sauvegardes :

```sh
sudo systemctl disable --now driolia driolia-schedule
sudo -u postgres dropdb driolia
sudo -u postgres dropuser driolia
sudo rm -rf /opt/driolia /etc/driolia /var/lib/driolia /var/cache/driolia /var/backups/driolia
sudo rm -f /etc/systemd/system/driolia*.service /usr/local/sbin/driolia
sudo userdel driolia
sudo userdel driolia-build
```

Si l'installation a mis Caddy en place, enlève aussi `/etc/caddy/driolia.caddy` et la ligne `import` de `/etc/caddy/Caddyfile`. Les serveurs gardent la clé SSH ou l'agent du panel : retire-les avant.

</details>

## Développer

Il faut Linux, Rust 1.99 ou plus récent, Node.js 24, un compilateur C et PostgreSQL 15 ou plus récent. Le compte PostgreSQL doit pouvoir créer des bases, car les tests en ont besoin :

```sh
sudo -u postgres psql -c "CREATE ROLE driolia LOGIN CREATEDB PASSWORD 'mot-de-passe'"
sudo -u postgres createdb --owner driolia driolia

cp .env.example .env
npm install
cargo run -- key:generate
cargo run -- migrate
npm run dev
```

Le panel s'ouvre sur <http://localhost:8010>, et la collecte tourne avec lui. Avant de proposer un changement, lis [CONTRIBUTING.md](CONTRIBUTING.md).

Driolia est écrit en Rust avec [Laravel pour Rust](https://laravel.com/rust/docs), htmx et Tailwind CSS.

## Licence

[MIT](LICENSE.md). Tu peux utiliser, modifier et redistribuer Driolia librement.
