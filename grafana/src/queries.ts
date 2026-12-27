/** What each type of query asks the panel. Nothing here needs Grafana to run. */

import type { Listing, Metric, PanelApi, Problem } from './api.ts';
import { historyFrames, problemsFrame, stateFrame } from './frames.ts';
import type { PlainFrame } from './frames.ts';
import { DEFAULT_STATE_METRICS, EVERYTHING } from './types.ts';
import type { PanelQuery } from './types.ts';

/** Replaces the variables of a value: one that holds several choices gives several values. */
export type Expand = (value: string) => string[];

export interface Period {
    from: string;
    to: string;
    points: number;
}

export interface Result {
    frames: PlainFrame[];
    warning?: string;
}

const TOO_LONG = 'La liste est trop longue : seule une partie est affichée.';

export async function run(api: PanelApi, query: PanelQuery, period: Period, expand: Expand): Promise<Result> {
    switch (query.queryType) {
        case 'state':
            return state(api, query, expand);
        case 'problems':
            return problems(api, query, period, expand);
        default:
            return history(api, query, period, expand);
    }
}

async function history(api: PanelApi, query: PanelQuery, period: Period, expand: Expand): Promise<Result> {
    const isOfMonitors = query.queryType === 'monitors';
    const metrics = [...new Set((query.metrics ?? []).flatMap(expand))];

    if (metrics.length === 0) {
        return { frames: [] };
    }

    const wanted = identifiers(isOfMonitors ? query.monitors : query.servers, expand);
    const every = wanted === null ? await (isOfMonitors ? api.monitors() : api.servers()) : null;
    const ids = wanted ?? every!.items.map((item) => item.id);

    if (ids.length === 0) {
        return { frames: [] };
    }

    const answer = await api.history({
        servers: isOfMonitors ? [] : ids,
        monitors: isOfMonitors ? ids : [],
        metrics,
        ...period,
    });

    return {
        frames: historyFrames(answer, query.statistic ?? 'average', Math.min(Date.parse(period.to), Date.now())),
        ...(every?.isComplete === false && { warning: TOO_LONG }),
    };
}

async function state(api: PanelApi, query: PanelQuery, expand: Expand): Promise<Result> {
    const wanted = identifiers(query.servers, expand);
    const keys = query.metrics?.length ? query.metrics.flatMap(expand) : DEFAULT_STATE_METRICS;
    const [servers, catalog] = await Promise.all([api.servers(), api.metrics()]);

    return {
        frames: [
            stateFrame(
                servers.items.filter((server) => wanted === null || wanted.includes(server.id)),
                keys.map((key) => describe(catalog, key))
            ),
        ],
        ...(!servers.isComplete && { warning: TOO_LONG }),
    };
}

async function problems(api: PanelApi, query: PanelQuery, { from, to }: Period, expand: Expand): Promise<Result> {
    const wanted = identifiers(query.servers, expand);
    const listings: Array<Listing<Problem>> = [await api.problems({ state: 'open' })];

    if (query.problems === 'period') {
        listings.push(await api.problems({ since: from }));
    }

    const found = new Map(listings.flatMap(({ items }) => items).map((problem) => [problem.id, problem]));
    const kept = [...found.values()].filter((problem) => {
        const isWanted =
            problem.server_id === null
                ? query.withMonitors !== false
                : wanted === null || wanted.includes(problem.server_id);

        return isWanted && (query.problems !== 'period' || Date.parse(problem.started_at) <= Date.parse(to));
    });

    kept.sort((one, other) => Date.parse(other.started_at) - Date.parse(one.started_at));

    return {
        frames: [problemsFrame(kept)],
        ...(listings.some(({ isComplete }) => !isComplete) && { warning: TOO_LONG }),
    };
}

/** Null for all of them. A variable that holds nothing gives an empty list, not everything. */
export function identifiers(values: string[] | undefined, expand: Expand): number[] | null {
    if (!values?.length) {
        return null;
    }

    const expanded = [...new Set(values.flatMap(expand))];

    if (expanded.includes(EVERYTHING)) {
        return null;
    }

    return expanded.map((value) => {
        if (!/^\d+$/.test(value)) {
            throw new Error(`« ${value} » n'est pas l'identifiant d'un serveur ou d'une sonde.`);
        }

        return Number(value);
    });
}

/** The name and the unit of a metric, also when only one of its instances is wanted. */
function describe(catalog: Metric[], key: string): Metric {
    const [name = key, instance = null] = key.split(/\[(.*)\]$/);
    const metric = catalog.find((known) => known.key === key) ?? catalog.find((known) => known.key === name);

    if (!metric) {
        return { key, name, instance, label: key, unit: 'count', group: '' };
    }

    const label = metric.key === key || instance === null ? metric.label : `${metric.label} · ${instance}`;

    return { ...metric, key, instance, label };
}
