# Contribuer

Les tickets et les propositions de changement sont bienvenus, en français ou en anglais. Pour une faille, suis plutôt [SECURITY.md](SECURITY.md).

Avant un gros changement, ouvre un ticket pour en parler.

## Règles

- Le code et ses commentaires sont en anglais. Les textes du panel sont en français, avec le tutoiement.
- Chaque changement de comportement vient avec un test. Les tests n'ont besoin d'aucun vrai serveur.
- Un changement de l'API met aussi à jour `resources/openapi.json`.
- Une migration publiée ne se modifie plus : ajoutes-en une autre.
- Jamais de vraie adresse, clé ou nom de serveur dans un test ou un exemple. Utilise `example.com` et `203.0.113.0/24`.

[AGENTS.md](AGENTS.md) décrit l'organisation du code.

## Vérifier

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
npm run build
shellcheck -x install.sh update.sh deploy/driolia
```

Pour essayer l'installation, prends une machine virtuelle Debian ou Ubuntu neuve : le script installe des paquets et des services.
