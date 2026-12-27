# Driolia data source for Grafana

[Driolia](https://github.com/osiomagency/driolia) is a free, open source and self-hosted panel that watches and manages Linux servers. This data source shows what your panel records in Grafana: servers, monitors (websites, ports, certificates) and problems, with the history that the panel already has.

![Dashboard with the state, processor, memory and disks of four servers](https://raw.githubusercontent.com/osiomagency/driolia/main/grafana/src/img/dashboard.png)

The texts of the plugin are in French, like those of the panel.

## Features

- **A ready-made dashboard**: state of the servers, availability, processor, memory, disks, network, load and open problems, for one server or a whole group.
- **History of servers and monitors** as lines, with the average, the lowest or the highest value of each period.
- **Current state of the servers** as a table, one row for each server.
- **Problems** as a table: those still open, or all those of the period.
- **Variables** that list the servers, the server groups or the monitors.

## Requirements

- Grafana 12.4 or later.
- A Driolia panel that the Grafana server can reach.
- An API token of this panel, limited to the state of the servers.

## Getting started

1. In the panel, open the **API** page and create a token with the access **État des serveurs seulement**.
2. In Grafana, open **Connections**, **Data sources**, **Add new data source**, and choose **Driolia**.
3. Fill in **Adresse du panel** with the address of the panel, without `/api/v1`, and **Jeton** with the token.
4. Click **Save & test**. The message says whether the panel answers, or what is wrong.
5. Open the **Dashboards** tab of the data source and import **Driolia, serveurs**.

Grafana stores the token encrypted and adds it to the requests on its server: it never reaches the browser. Anyone who can use the data source in Grafana sees what the token opens.

## Build your own panels

The query editor offers four types:

| Type | What it shows |
| --- | --- |
| Historique des serveurs | Metrics of the servers over time |
| Historique des sondes | Metrics of the monitors over time |
| État actuel des serveurs | A table with one row for each server |
| Problèmes | A table of the problems |

Leave the servers empty to have them all. A metric covers every disk or network interface: for a single one, type for example `disk.used_percent[/data]`.

## Limits

- Grafana alerts are not supported. The panel sends its own alerts.
- A line has 240 points at most. The panel keeps minutes for 3 days, quarters of an hour for 15 days, hours for 100 days and days for 3 years, so older periods are less detailed.
- The panel accepts 120 requests a minute for each account.

## Help and contributions

Report a problem or suggest an idea in the [issues of the repository](https://github.com/osiomagency/driolia/issues). To work on the plugin, read [CONTRIBUTING.md](https://github.com/osiomagency/driolia/blob/main/grafana/CONTRIBUTING.md).
