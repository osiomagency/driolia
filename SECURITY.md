# Sécurité

## Signaler une faille

N'ouvre pas de ticket public. Utilise le bouton « Report a vulnerability » de l'onglet « Security » du dépôt : le message reste privé jusqu'à la correction.

Explique comment reproduire le problème, avec la version (`sudo driolia status`) et ce qu'il permet de faire. Enlève les adresses, les jetons et les mots de passe de tes exemples.

Seule la dernière version reçoit des corrections.

## Ce qu'il faut savoir avant d'installer

- **Le panel est une clé de tous tes serveurs.** Il garde les clés SSH qu'il crée et peut lancer des commandes en root. Installe-le sur une machine à part, tenue à jour.
- **`/etc/driolia/driolia.env` est secret.** Sa clé `APP_KEY` chiffre les clés SSH et les autres secrets de la base. Ne le publie jamais, et ne le range pas à côté des sauvegardes de la base.
- **Qui a le terminal a tout.** Un rôle avec cette permission peut faire sur un serveur tout ce que peut le compte SSH du panel.
- **Un serveur sensible** peut se contenter de l'agent « métriques seulement », qui n'exécute aucune commande du panel.

Dans « Accès », puis « Règles de connexion », tu peux exiger une clé d'accès et limiter les adresses autorisées.
