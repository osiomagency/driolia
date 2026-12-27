# Working on the Grafana plugin

To install the plugin from this repository, read [INSTALLATION.md](INSTALLATION.md) (in French).

## Try it with fictional servers

With Docker, from this folder:

```sh
docker compose up --build
```

Then open http://localhost:3000/d/driolia-serveurs. There is nothing to configure and no account: the plugin is built, the data source is ready, and `sample-panel/server.js` answers like the API of a panel, with four servers and two monitors. One of the servers stopped answering two hours ago, on purpose.

Another version of Grafana: `GRAFANA_VERSION=12.4.0 docker compose up --build`.

## Build

With Node.js 22.18 or later:

```sh
npm ci
npm run package
```

The second command checks the types, runs the tests, builds `dist/` and writes `driolia-panel-datasource.zip`.

## Publish a version

1. Change the version in `package.json` and describe it in `CHANGELOG.md`.
2. Run `npm run package`, commit, and add a tag such as `grafana-v1.0.0`.
3. Submit the archive and the address of the tag on grafana.com.

A first submission is not signed. Signing needs Node.js 24.5 or later. Once Grafana Labs has approved the plugin, sign each version between the build and the archive, with a token that never goes in the repository:

```sh
npm run build
GRAFANA_ACCESS_POLICY_TOKEN=… npm run sign
node package.js
```
