import assert from 'node:assert/strict';
import { test } from 'node:test';

import { PanelApi } from './api.ts';
import type { Parameters, Problem, Server } from './api.ts';
import { run } from './queries.ts';
import type { PanelQuery } from './types.ts';

type Sources = Array<{ id: number; name: string; series: unknown[] }>;

const PERIOD = { from: '2026-12-26T10:00:00.000Z', to: '2026-12-26T12:00:00.000Z', points: 1200 };

const CATALOG = [
    metric('cpu.usage', 'Processeur utilisé', 'percent'),
    metric('disk.used_percent', 'Espace disque utilisé', 'percent'),
    metric('up', 'Serveur joignable', 'state'),
];

function metric(key: string, label: string, unit: string) {
    const [name = key, instance = null] = key.split(/\[(.*)\]$/);

    return { key, name, instance, label, unit, group: 'Groupe' };
}

function server(id: number, changes: Partial<Server> = {}): Server {
    return {
        id,
        name: `serveur-${id}`,
        status: 'online',
        group: null,
        metrics: {},
        last_error: null,
        last_seen_at: null,
        maintenance_until: null,
        ...changes,
    };
}

function problem(id: number, changes: Partial<Problem>): Problem {
    return {
        id,
        title: `Problème ${id}`,
        detail: null,
        severity: 'warning',
        state: 'open',
        server_id: null,
        monitor_id: null,
        source: null,
        started_at: '2026-12-26T09:00:00Z',
        resolved_at: null,
        duration_seconds: 60,
        acknowledged_by: null,
        note: null,
        ...changes,
    };
}

function page(items: unknown[]) {
    return { data: items, next_page_url: null };
}

function historyOf(sources: Sources) {
    return { step: 60, gap_seconds: 300, servers: sources, monitors: [] };
}

function series(key: string, label: string, times: string[], unit = 'percent') {
    const points = times.map((time, index) => ({ time, average: index + 1, lowest: 0, highest: 10 }));

    return { ...metric(key, label, unit), points };
}

/** An API that answers from this table, and remembers what it was asked. */
function fakeApi(answers: Record<string, unknown | ((parameters: Parameters) => unknown)>) {
    const calls: Array<[string, Parameters]> = [];
    const api = new PanelApi(async (path, parameters) => {
        calls.push([path, parameters]);

        const answer = answers[path];

        return typeof answer === 'function' ? answer(parameters) : answer;
    });

    return { api, calls };
}

const query = (changes: Partial<PanelQuery>): PanelQuery => ({ refId: 'A', ...changes });

/** Replaces $all and $none, and leaves the rest. */
const expand = (value: string) => ({ $all: ['1', '2'], $none: [] as string[], $every: ['*'] })[value] ?? [value];

const names = (frames: Array<{ fields: Array<{ config: Record<string, unknown> }> }>) =>
    frames.map((frame) => frame.fields[1]?.config.displayNameFromDS);

test('a history asks for the servers of a variable with a single call', async () => {
    const { api, calls } = fakeApi({ '/history': historyOf([]) });

    await run(api, query({ queryType: 'servers', servers: ['$all'], metrics: ['cpu.usage', 'up'] }), PERIOD, expand);

    assert.deepEqual(calls, [
        [
            '/history',
            { servers: '1,2', metrics: 'cpu.usage,up', from: PERIOD.from, to: PERIOD.to, points: 240 },
        ],
    ]);
});

test('no server means all of them, but an empty variable means none', async () => {
    const { api, calls } = fakeApi({ '/servers': page([server(1), server(7)]), '/history': historyOf([]) });

    for (const servers of [[], ['$every']]) {
        calls.length = 0;
        await run(api, query({ servers, metrics: ['up'] }), PERIOD, expand);
        assert.equal(calls.find(([path]) => path === '/history')?.[1].servers, '1,7');
    }

    calls.length = 0;
    assert.deepEqual(await run(api, query({ servers: ['$none'], metrics: ['up'] }), PERIOD, expand), { frames: [] });
    assert.deepEqual(calls, []);
});

test('a long list of servers is split to stay within the limits of the panel', async () => {
    const servers = Array.from({ length: 120 }, (_, index) => server(index + 1));
    const { api, calls } = fakeApi({ '/servers': page(servers), '/history': historyOf([]) });

    await run(api, query({ metrics: ['up'] }), PERIOD, expand);

    const asked = calls.filter(([path]) => path === '/history').map(([, { servers }]) => String(servers).split(',').length);
    assert.deepEqual(asked, [50, 50, 20]);
});

test('an unknown variable is refused instead of showing something else', async () => {
    const { api } = fakeApi({});

    await assert.rejects(run(api, query({ servers: ['$oubli'], metrics: ['up'] }), PERIOD, expand), /\$oubli/);
});

test('lines are named after what sets them apart', async () => {
    const times = ['2026-12-26T10:00:00Z'];
    const cpu = series('cpu.usage', 'Processeur utilisé', times);
    const root = series('disk.used_percent[/]', 'Espace disque utilisé', times);
    const data = series('disk.used_percent[/data]', 'Espace disque utilisé', times);
    const named = async (sources: Sources, statistic?: PanelQuery['statistic']) => {
        const { api } = fakeApi({ '/history': historyOf(sources) });

        return names((await run(api, query({ servers: ['1'], metrics: ['cpu.usage'], statistic }), PERIOD, expand)).frames);
    };

    assert.deepEqual(await named([{ id: 1, name: 'web', series: [cpu] }]), ['Processeur utilisé']);
    assert.deepEqual(await named([{ id: 1, name: 'web', series: [cpu] }], 'highest'), ['Processeur utilisé, maximum']);
    assert.deepEqual(
        await named([
            { id: 1, name: 'web', series: [cpu] },
            { id: 2, name: 'base', series: [cpu] },
        ]),
        ['web', 'base']
    );
    assert.deepEqual(
        await named([
            { id: 1, name: 'web', series: [root, data] },
            { id: 2, name: 'base', series: [root] },
        ]),
        ['web · /', 'web · /data', 'base · /']
    );
    assert.deepEqual(
        await named([
            { id: 1, name: 'web', series: [cpu, root] },
            { id: 2, name: 'base', series: [] },
        ]),
        ['Processeur utilisé', 'Espace disque utilisé · /']
    );
});


test('a silence interrupts the line, in the middle as at the end', async () => {
    const times = ['2026-12-26T10:00:00Z', '2026-12-26T10:01:00Z', '2026-12-26T10:30:00Z'];
    const { api } = fakeApi({
        '/history': historyOf([{ id: 1, name: 'web', series: [series('cpu.usage', 'Processeur utilisé', times)] }]),
    });

    const { frames } = await run(api, query({ servers: ['1'], metrics: ['cpu.usage'] }), PERIOD, expand);
    const [time, value] = frames[0]!.fields;

    assert.deepEqual(value!.values, [1, 2, null, 3, null]);
    assert.equal(time!.values[2], Date.parse('2026-12-26T10:02:00Z'));
    assert.equal(time!.values[4], Date.parse('2026-12-26T10:31:00Z'));
    assert.equal(value!.config.unit, 'percent');
    assert.deepEqual(value!.labels, { source: 'web', metric: 'Processeur utilisé' });
});

test('the state shows the fullest disk, and nothing measured on a silent server', async () => {
    const metrics = { 'cpu.usage': 12, 'disk.used_percent[/]': 40, 'disk.used_percent[/data]': 91, 'disk.used_percents': 99 };
    const { api } = fakeApi({
        '/servers': page([server(1, { metrics }), server(2, { metrics, status: 'offline' }), server(3)]),
        '/metrics': { data: CATALOG },
    });

    const { frames } = await run(api, query({ queryType: 'state', servers: ['$all'] }), PERIOD, expand);
    const column = (name: string) => frames[0]!.fields.find((field) => field.name === name)?.values;

    assert.deepEqual(column('Identifiant'), ['1', '2']);
    assert.deepEqual(column('État'), ['online', 'offline']);
    assert.deepEqual(column('Espace disque utilisé'), [91, null]);
    assert.deepEqual(column('Processeur utilisé'), [12, null]);
});

test('one disk of the state keeps its unit and says which it is', async () => {
    const { api } = fakeApi({
        '/servers': page([server(1, { metrics: { 'disk.used_percent[/data]': 91 } })]),
        '/metrics': { data: CATALOG },
    });

    const metrics = ['disk.used_percent[/data]'];
    const { frames } = await run(api, query({ queryType: 'state', metrics }), PERIOD, expand);
    const field = frames[0]!.fields.find(({ name }) => name === 'Espace disque utilisé · /data');

    assert.deepEqual(field?.values, [91]);
    assert.equal(field?.config.unit, 'percent');
});

test('the problems of a period include those that began before it and are still open', async () => {
    const open = [
        problem(1, { server_id: 1, started_at: '2026-12-01T00:00:00Z' }),
        problem(2, { server_id: 9 }),
        problem(3, { monitor_id: 4 }),
        problem(4, { server_id: 1, started_at: '2026-12-26T13:00:00Z' }),
    ];
    const recent = [open[1]!, open[3]!, problem(5, { server_id: 2, state: 'resolved', started_at: '2026-12-26T11:00:00Z' })];
    const { api, calls } = fakeApi({ '/problems': ({ state }: Parameters) => page(state === 'open' ? open : recent) });
    const titles = async (changes: Partial<PanelQuery>) => {
        const { frames } = await run(api, query({ queryType: 'problems', ...changes }), PERIOD, expand);

        return frames[0]!.fields.find(({ name }) => name === 'Problème')?.values;
    };

    assert.deepEqual(await titles({ servers: ['$all'], problems: 'period', withMonitors: false }), ['Problème 5', 'Problème 1']);
    assert.deepEqual(await titles({ servers: ['$all'], problems: 'period' }), ['Problème 5', 'Problème 3', 'Problème 1']);
    assert.deepEqual(await titles({}), ['Problème 4', 'Problème 2', 'Problème 3', 'Problème 1']);
    // The panels of a dashboard share these lists.
    assert.equal(calls.length, 2);
});

test('a list is read to its end, and says when it is too long', async () => {
    const { api, calls } = fakeApi({
        '/servers': ({ page }: Parameters) => ({ data: [server(Number(page))], next_page_url: page === 3 ? null : 'x' }),
        '/problems': { data: [], next_page_url: 'x' },
        '/history': historyOf([]),
    });

    await run(api, query({ metrics: ['up'] }), PERIOD, expand);
    assert.equal(calls.at(-1)?.[1].servers, '1,2,3');
    assert.match((await run(api, query({ queryType: 'problems' }), PERIOD, expand)).warning ?? '', /trop longue/);
});

test('a failure is not kept for the next panels', async () => {
    let attempts = 0;
    const api = new PanelApi(async () => {
        attempts += 1;

        if (attempts === 1) {
            throw new Error('panne');
        }

        return page([server(1)]);
    });

    await assert.rejects(api.servers(), /panne/);
    assert.equal((await api.servers()).items.length, 1);
});
