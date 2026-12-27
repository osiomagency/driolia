# Driolia dans Grafana

Cette source de données lit l'API du panel : pas besoin de Prometheus, et l'historique déjà enregistré est visible tout de suite. Un tableau de bord prêt à l'emploi est fourni avec : processeur, mémoire, disques, réseau, disponibilité et problèmes en cours, avec un serveur ou un groupe à choisir dans une liste.

Il faut Grafana 12.4 ou plus récent, et un serveur Grafana qui peut joindre l'adresse du panel.

## Installer

Sur Linux, avec Grafana installé par un paquet deb ou rpm :

1. Copie `driolia-panel-datasource.zip` sur le serveur de Grafana et décompresse-le dans le dossier des plugins :

   ```sh
   sudo unzip driolia-panel-datasource.zip -d /var/lib/grafana/plugins
   sudo chown -R grafana:grafana /var/lib/grafana/plugins/driolia-panel-datasource
   ```

2. Autorise ce plugin dans `/etc/grafana/grafana.ini`. Grafana refuse sinon ceux que Grafana Labs n'a pas signés :

   ```ini
   [plugins]
   allow_loading_unsigned_plugins = driolia-panel-datasource
   ```

   Si cette ligne contient déjà un plugin, ajoute celui-ci après une virgule.

3. Redémarre Grafana : `sudo systemctl restart grafana-server`.

Avec Docker, décompresse l'archive dans le dossier monté sur `/var/lib/grafana/plugins` et donne la variable `GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS=driolia-panel-datasource`.

Pour mettre à jour, remplace le dossier du plugin par celui de la nouvelle archive et redémarre Grafana.

## Brancher le panel

1. Dans le panel, ouvre la page API et crée un jeton avec l'accès « État des serveurs seulement ».
2. Dans Grafana, ouvre Connections, Data sources, Add new data source, et choisis Driolia.
3. Donne l'adresse du panel, sans `/api/v1`, et le jeton. Si le panel redirige `http` vers `https`, donne l'adresse en `https`.
4. Clique sur Save & test : le message dit si le panel répond, ou ce qui ne va pas.
5. Dans l'onglet Dashboards de la source, clique sur Import en face de « Driolia, serveurs ».

Grafana garde le jeton chiffré et l'ajoute lui-même aux requêtes : il n'arrive jamais dans le navigateur. En revanche, toute personne qui peut utiliser cette source dans Grafana voit ce que le jeton ouvre. Un jeton à accès complet n'apporte rien ici.

## Faire ses propres graphiques

L'éditeur de requête propose :

- **Historique des serveurs** et **Historique des sondes** : des courbes, en moyenne, minimum ou maximum.
- **État actuel des serveurs** : un tableau, une ligne par serveur. Avec plusieurs disques, c'est le plus rempli qui compte.
- **Problèmes** : un tableau, ceux en cours ou tous ceux de la période.

Laisse les serveurs vides pour les avoir tous. Une métrique couvre tous les disques ou toutes les interfaces : pour un seul, écris par exemple `disk.used_percent[/data]`.

Une variable de type Query liste les serveurs, les groupes ou les sondes. Utilise-la ensuite sous la forme `$nom`.

## À savoir

- Pas d'alertes Grafana sur ces données : elles demandent un plugin avec un programme côté serveur. Les alertes du panel, elles, continuent.
- Une courbe a 240 points au plus. Le panel garde les minutes 3 jours, les quarts d'heure 15 jours, les heures 100 jours et les jours 3 ans : une période ancienne est donc moins détaillée.
- Le panel accepte 120 requêtes par minute et par compte. Un graphique en fait une seule, même avec 50 serveurs.
- Une courbe s'interrompt quand le panel n'a rien reçu.

## Modifier le plugin

Depuis ce dossier, avec Node.js 22.18 ou plus récent :

```sh
npm ci
npm run package
```

La deuxième commande vérifie les types, lance les tests, construit `dist/` et refait `driolia-panel-datasource.zip`.
