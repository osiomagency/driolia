/**
 * Answers like the API of a Driolia panel, with fictional servers: enough to try the plugin without installing the
 * panel. The values only depend on the time, so that a chart does not change when it is loaded again.
 */
import { createServer } from 'node:http';

const TOKEN = 'driolia_sample';
const PORT = 8000;
const MINUTE = 60;
const DAY = 86_400;
const GIB = 2 ** 30;

/** Name, label, unit, group, then the middle and the swing of the values. */
const METRICS = [
    ['up', 'Serveur joignable', 'state', 'Disponibilité', 1, 0],
    ['system.uptime', 'Allumé depuis', 'duration', 'Disponibilité', 42 * DAY, 0],
    ['cpu.usage', 'Processeur utilisé', 'percent', 'Processeur', 34, 18],
    ['load.per_core', 'Charge par cœur, sur 5 min', 'count', 'Processeur', 0.4, 0.25],
    ['memory.used_percent', 'Mémoire utilisée', 'percent', 'Mémoire', 58, 9],
    ['memory.used', 'Mémoire utilisée, en octets', 'bytes', 'Mémoire', 4.6 * GIB, 0.7 * GIB],
    ['disk.used_percent', 'Espace disque utilisé', 'percent', 'Disques', 61, 2, ['/', '/data']],
    ['io.read', 'Lecture sur le disque', 'bytes_per_second', 'Disques', 2_400_000, 1_900_000, ['sda']],
    ['io.write', 'Écriture sur le disque', 'bytes_per_second', 'Disques', 5_200_000, 3_800_000, ['sda']],
    ['net.in', 'Trafic entrant', 'bytes_per_second', 'Réseau', 1_800_000, 1_300_000, ['eth0']],
    ['net.out', 'Trafic sortant', 'bytes_per_second', 'Réseau', 3_900_000, 2_900_000, ['eth0']],
    ['updates.pending', 'Mises à jour en attente', 'count', 'Système', 7, 0],
    ['probe.up', 'Sonde joignable', 'state', 'Sondes', 1, 0],
    ['probe.latency', 'Temps de réponse', 'milliseconds', 'Sondes', 86, 40],
    ['probe.certificate_days', 'Validité du certificat', 'days', 'Sondes', 61, 0],
].map(([name, label, unit, group, middle, swing, instances = [null]]) => ({
    name,
    label,
    unit,
    group,
    middle,
    swing,
    instances,
}));

const GROUPS = [
    { id: 1, name: 'Production', server_ids: [1, 2, 3] },
    { id: 2, name: 'Sauvegardes', server_ids: [4] },
];

/** The last one stopped answering two hours ago, to show how a line stops and what the state says. */
const SERVERS = ['web-1', 'web-2', 'db-1', 'backup-1'].map((name, index) => {
    const id = index + 1;
    const { id: groupId, name: groupName } = GROUPS.find(({ server_ids }) => server_ids.includes(id));

    return { id, name, group: { id: groupId, name: groupName }, silentFor: id === 4 ? 2 * 3600 : 0 };
});

const MONITORS = [
    { id: 1, name: 'example.com', type: 'http', target: 'https://example.com' },
    { id: 2, name: 'shop.example.com', type: 'http', target: 'https://shop.example.com' },
];

const now = () => Math.floor(Date.now() / 1000);
const date = (seconds) => new Date(seconds * 1000).toISOString();
const isOfMonitors = ({ name }) => name.startsWith('probe.');
const keyOf = ({ name }, instance) => (instance === null ? name : `${name}[${instance}]`);
const describe = ({ name, label, unit, group }, key, instance) => ({ key, name, instance, label, unit, group });

/** A daily rhythm, and some agitation on top. */
function valueAt({ name, unit, middle, swing }, instance, seed, time) {
    if (name === 'system.uptime') {
        return middle + seed * DAY + (time % DAY);
    }

    if (swing === 0) {
        return unit === 'state' ? 1 : middle + seed;
    }

    const shift = seed * 1.7 + (instance?.length ?? 0);
    const daily = Math.sin((time / DAY) * 2 * Math.PI + shift);
    const agitation = Math.sin(time / 611 + shift * 3) * 0.6 + Math.sin(time / 173 + shift * 5) * 0.4;
    const value = middle * (1 + (seed - 2) * 0.12) + swing * (daily * 0.6 + agitation * 0.4);

    return Math.round(Math.max(unit === 'percent' ? Math.min(value, 100) : value, 0) * 100) / 100;
}

function* readings(isMonitor) {
    for (const metric of METRICS) {
        if (isOfMonitors(metric) === isMonitor) {
            for (const instance of metric.instances) {
                yield { metric, instance, key: keyOf(metric, instance) };
            }
        }
    }
}

const metricsNow = (id, isMonitor, time) =>
    Object.fromEntries([...readings(isMonitor)].map(({ metric, instance, key }) => [key, valueAt(metric, instance, id, time)]));

const servers = () =>
    SERVERS.map(({ id, name, group, silentFor }) => ({
        id,
        name,
        status: silentFor > 0 ? 'offline' : 'online',
        group,
        metrics: metricsNow(id, false, now() - silentFor),
        last_error: silentFor > 0 ? 'Le serveur ne répond pas.' : null,
        last_seen_at: date(now() - silentFor),
        maintenance_until: null,
    }));

const monitors = () =>
    MONITORS.map((monitor) => ({ ...monitor, status: 'online', metrics: metricsNow(monitor.id, true, now()) }));

const problems = () =>
    [
        { id: 3, title: 'Serveur injoignable', detail: 'Aucune réponse.', severity: 'critical', server_id: 4, source: 'backup-1', age: 2 * 3600 },
        { id: 2, title: 'Mises à jour en attente', detail: 'Il y en a 8.', severity: 'info', server_id: 1, source: 'web-1', age: 9 * 3600, acknowledged_by: 'Camille' },
        { id: 1, title: 'Temps de réponse élevé', detail: 'Au-dessus de 500 ms.', severity: 'warning', monitor_id: 2, source: 'shop.example.com', age: 6 * 3600, lasted: 900 },
    ].map(({ age, lasted, ...problem }) => ({
        server_id: null,
        monitor_id: null,
        acknowledged_by: null,
        note: null,
        ...problem,
        state: lasted ? 'resolved' : 'open',
        started_at: date(now() - age),
        resolved_at: lasted ? date(now() - age + lasted) : null,
        duration_seconds: lasted ?? age,
    }));

function history(parameters) {
    const list = (name) => (parameters.get(name) ?? '').split(',').filter(Boolean);
    const end = Math.min(Date.parse(parameters.get('to')) / 1000 || now(), now());
    const start = Date.parse(parameters.get('from')) / 1000 || end - DAY;
    const wanted = list('metrics');
    const step = Math.max(Math.ceil((end - start) / Number(parameters.get('points') ?? 240) / MINUTE), 1) * MINUTE;

    const seriesOf = (id, isMonitor, lastSeen) =>
        [...readings(isMonitor)]
            .filter(({ metric, key }) => wanted.length === 0 || wanted.includes(key) || wanted.includes(metric.name))
            .map(({ metric, instance, key }) => {
                const points = [];

                for (let time = Math.ceil(start / step) * step; time <= Math.min(end, lastSeen); time += step) {
                    const average = valueAt(metric, instance, id, time);
                    const spread = metric.swing * 0.15;

                    points.push({
                        time: date(time),
                        average,
                        lowest: Math.max(average - spread, 0),
                        highest: metric.unit === 'percent' ? Math.min(average + spread, 100) : average + spread,
                    });
                }

                return { ...describe(metric, key, instance), points };
            });
    const sources = (all, ids, isMonitor) =>
        all
            .filter(({ id }) => ids.includes(String(id)))
            .map(({ id, name, silentFor = 0 }) => ({ id, name, series: seriesOf(id, isMonitor, now() - silentFor) }));

    return {
        from: date(start),
        to: date(end),
        step,
        gap_seconds: Math.max((step * 5) / 2, 300),
        servers: sources(SERVERS, list('servers'), false),
        monitors: sources(MONITORS, list('monitors'), true),
    };
}

const page = (data) => ({ data, current_page: 1, last_page: 1, per_page: 200, total: data.length, next_page_url: null });

function filteredProblems(parameters) {
    const state = parameters.get('state');
    const since = Date.parse(parameters.get('since') ?? '') || 0;

    return problems().filter(
        (problem) => (!state || problem.state === state) && Date.parse(problem.started_at) >= since
    );
}

const ANSWERS = {
    '/api/v1/me': () => ({ name: 'Camille', role: 'viewer', token: { name: 'Grafana', scopes: ['state'], expires_at: null } }),
    '/api/v1/metrics': () => ({ data: METRICS.map((metric) => describe(metric, metric.name, null)) }),
    '/api/v1/server-groups': () => ({ data: GROUPS }),
    '/api/v1/servers': () => page(servers()),
    '/api/v1/monitors': () => page(monitors()),
    '/api/v1/problems': (parameters) => page(filteredProblems(parameters)),
    '/api/v1/history': history,
};

createServer(({ url, headers }, response) => {
    const { pathname, searchParams } = new URL(url, 'http://sample-panel');
    const answer = Object.hasOwn(ANSWERS, pathname) ? ANSWERS[pathname] : null;
    const [status, body] =
        headers.authorization !== `Bearer ${TOKEN}`
            ? [401, { message: 'Unauthenticated.' }]
            : answer
              ? [200, answer(searchParams)]
              : [404, { message: 'Not Found' }];

    response.writeHead(status, { 'Content-Type': 'application/json' }).end(JSON.stringify(body));
}).listen(PORT, () => console.log(`Sample panel on port ${PORT}`));
